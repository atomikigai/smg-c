/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_UNPACK_H
#define SMG_UNPACK_H

#include "app/progress.h"
#include "app/scan.h"
#include "common/smg_types.h"

/* Check if repack can use smg's own FitGirl unpacker (smg-unarc.exe) */
bool smg_unpack_supported(const smg_scan_report_t *rep);

/* Filter repack archives based on selected components */
void smg_unpack_select_archives(const smg_scan_report_t *rep,
                                const char *selected_components_opt,
                                smg_strvec_t *out_tool_archives,
                                smg_strvec_t *out_game_archives);

/* Extract {tmp} tools + {app} files from Inno setup, embed smg-unarc.exe, apply SetIniString */
smg_err_t smg_unpack_prepare(const char *setup_path,
                             const smg_scan_report_t *rep,
                             const char *tools_dir,
                             const char *dest_dir,
                             bool low_ram,
                             size_t *out_placed);

/* Tune CLS.ini memory / temp / threads for worker */
void smg_unpack_tune_cls(const char *tools_dir, uint64_t worker_bytes, const char *win_temp, size_t threads_opt);

/* Extract tool archives (e.g. fg-05.bin with xt3/xt4) directly into T:\ (tools_dir) */
smg_err_t smg_unpack_extract_tools(const char *game_dir,
                                   const char *runtime,
                                   const char *prefix,
                                   const char *setup_folder,
                                   const char *dest_dir,
                                   const char *tools_dir,
                                   const smg_strvec_t *archives,
                                   uint64_t memory_limit,
                                   uint64_t timeout_s,
                                   smg_progress_t *prog);

/* Extract a list of game archives via parallel Wine smg-unarc.exe workers inside sandbox */
smg_err_t smg_unpack_extract_all(const char *game_dir,
                                 const char *runtime,
                                 const char *prefix,
                                 const char *setup_folder,
                                 const char *dest_dir,
                                 const char *tools_dir,
                                 const smg_strvec_t *archives,
                                 size_t wanted_workers,
                                 size_t threads_per_worker,
                                 uint64_t memory_limit,
                                 uint64_t timeout_s,
                                 smg_progress_t *prog);

/* Append _Redist .addon entries into _Redist/fitgirl.md5 (only if optional archives were installed) */
void smg_unpack_merge_addons(const char *dest_dir, bool installed_optional);

#endif /* SMG_UNPACK_H */
