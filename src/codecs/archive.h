/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_ARCHIVE_H
#define SMG_ARCHIVE_H

#include "common/smg_types.h"

/* Public FreeArc operations */
bool      smg_archive_supports_all_blocks(const char *archive_path);
bool      smg_archive_uses_srep_magic(const char *archive_path);
smg_err_t smg_archive_extract_into(const char *archive_path, const char *dest, uint64_t memory_limit, size_t *out_count);
smg_err_t smg_archive_verify_extracted(const char *archive_path, const char *output_dir);

/* CLI entry point for `smg archive ...` */
smg_err_t smg_archive_cli(int argc, char **argv);

#endif /* SMG_ARCHIVE_H */
