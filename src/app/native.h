/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_NATIVE_H
#define SMG_NATIVE_H

#include "app/scan.h"
#include "common/smg_types.h"

#define SMG_NATIVE_MODE "inno-nativo"

/* Sandboxed native Inno analysis (`bwrap` running `/smg native-scan`) */
smg_err_t smg_native_analyse(const char *setup_path,
                             const char *work_dir,
                             uint64_t timeout_s,
                             uint64_t memory_limit,
                             smg_scan_report_t *out_report);

/* Hidden internal worker (`smg native-scan`) */
smg_err_t smg_native_worker_cli(void);

/* Stage verified files from work/files into <dest_parent>/.smg-inno-* */
smg_err_t smg_native_stage(const char *work_dir,
                           const smg_scan_report_t *report,
                           const char *dest_dir,
                           char **out_stage_dir);

/* Atomically publish stage -> dest (with idempotent crash-recovery check) */
smg_err_t smg_native_publish(const char *stage_dir, const char *dest_dir);

#endif /* SMG_NATIVE_H */
