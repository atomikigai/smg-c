/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_INSPECT_H
#define SMG_INSPECT_H

#include "app/progress.h"
#include "common/smg_types.h"

typedef struct {
    char *name;
    bool  optional;
    char *status; /* "verified" | "optional_missing" */
} smg_inspect_bin_t;

typedef struct {
    bool               verified;
    char              *installer; /* "inno" | "unknown" */
    char              *version;   /* nullable */
    bool               fitgirl;
    char              *mode;      /* "silent" | "interactive" */
    smg_strvec_t       arguments;
    smg_inspect_bin_t *bins;
    size_t             bin_count;
} smg_inspect_report_t;

void      smg_inspect_report_free(smg_inspect_report_t *r);
smg_err_t smg_inspect_collect(const char *setup_path, bool verify,
                              smg_byte_progress_t *bp_opt,
                              smg_inspect_report_t *out);
smg_err_t smg_inspect_cli(const char *setup_path, bool json, bool verify);

#endif /* SMG_INSPECT_H */
