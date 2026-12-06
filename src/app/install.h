/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_INSTALL_H
#define SMG_INSTALL_H

#include "common/smg_types.h"

typedef struct {
    const char *setup;
    const char *recipe;
    const char *id;
    const char *dir;
    const char *runtime;
    const char *exe;
    uint64_t    timeout_s;
    bool        has_max_ram;
    uint64_t    max_ram_bytes;
    const char *components;
    bool        progress_json;
    bool        no_shortcut;
    bool        use_current_display;
    size_t      unpack_jobs; /* 0 = auto */
    bool        low_ram;
    bool        use_setup;
    bool        native;
    const char *expected_sha256;
    bool        accept_risk;
} smg_install_opts_t;

smg_err_t smg_install_execute(const smg_install_opts_t *opts);
smg_err_t smg_install_cli(int argc, char **argv);
smg_err_t smg_plan_cli(const char *setup_path);
smg_err_t smg_library_cli(int argc, char **argv);
smg_err_t smg_catalog_cli(int argc, char **argv);

#endif /* SMG_INSTALL_H */
