/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_PREREQUISITES_H
#define SMG_PREREQUISITES_H

#include "app/progress.h"
#include "app/scan.h"
#include "common/smg_types.h"
#include <yyjson.h>

typedef enum {
    SMG_PKG_VCREDIST_X64   = 0,
    SMG_PKG_VCREDIST_X86   = 1,
    SMG_PKG_DIRECTX_LEGACY = 2
} smg_pkg_id_t;

typedef struct {
    smg_pkg_id_t id;
    const char  *slug;
    const char  *name;
    const char  *version;
    const char  *sha256;
    const char  *url;
} smg_pkg_spec_t;

typedef struct {
    smg_pkg_id_t id;
    char        *version;
    char        *source;
    char         sha256[65];
    bool         reused;
} smg_prereq_receipt_t;

const smg_pkg_spec_t *smg_prereq_spec(smg_pkg_id_t id);
bool                  smg_prereq_parse_id(const char *s, smg_pkg_id_t *out);

/* Detect required prerequisites from scan report (components + install run entries) */
size_t smg_prereq_detect_from_report(const smg_scan_report_t *rep, smg_pkg_id_t out[3]);

/* Install/verify packages for a game inside its isolated prefix */
smg_err_t smg_prereq_install_for_game(const char *root,
                                      const char *game_dir,
                                      const char *runtime,
                                      const char *prefix,
                                      const smg_pkg_id_t *pkgs,
                                      size_t pkg_count,
                                      bool force,
                                      uint64_t timeout_s,
                                      smg_progress_t *prog,
                                      smg_prereq_receipt_t **out_receipts,
                                      size_t *out_count);

void smg_prereq_receipts_free(smg_prereq_receipt_t *r, size_t n);
yyjson_mut_val *smg_prereq_receipts_to_json(yyjson_mut_doc *doc, const smg_prereq_receipt_t *r, size_t n);

/* CLI entry point for `smg prerequisites ...` */
smg_err_t smg_prerequisites_cli(int argc, char **argv);

#endif /* SMG_PREREQUISITES_H */
