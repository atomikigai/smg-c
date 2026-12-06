/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_SCAN_H
#define SMG_SCAN_H

#include "common/smg_types.h"
#include "inno/inno.h"
#include "inno/pascalscript.h"
#include <yyjson.h>

typedef enum {
    SMG_SEV_INFO    = 0,
    SMG_SEV_REVISAR = 1,
    SMG_SEV_ROJO    = 2
} smg_severity_t;

typedef enum {
    SMG_VERDICT_LIMPIO  = 0,
    SMG_VERDICT_REVISAR = 1,
    SMG_VERDICT_ROJO    = 2
} smg_verdict_t;

typedef struct {
    smg_severity_t severity;
    char          *kind;
    char          *detail;
} smg_finding_t;

typedef struct {
    char *phase; /* "install" | "uninstall" */
    char *program;
    char *parameters;
    bool  postinstall;
    bool  unchecked;
    bool  skip_if_silent;
    bool  shell_execute;
} smg_run_info_t;

typedef struct {
    char *root;
    char *key;
    char *name;
    char *value;
} smg_reg_info_t;

typedef struct {
    char *name;
    char *description;
    bool  is_default;
    bool  fixed;
    bool  redist;
} smg_comp_info_t;

typedef struct {
    char    *destination;
    uint64_t size;
    char     sha256[65];
    bool     pe;
    char    *hashlookup; /* nullable */
    bool     has_vt;
    uint64_t vt_malicious;
} smg_embedded_t;

typedef struct {
    char        *status;
    char        *version;
    smg_strvec_t detections;
} smg_engine_t;

typedef struct {
    bool              present;
    smg_strvec_t      externals;
    smg_strvec_t      dll_imports;
    smg_strvec_t      urls;
    size_t            instructions;
    smg_strvec_t      archives;
    smg_strvec_t      tool_archives;
    smg_ini_write_t  *ini_writes;
    size_t            ini_write_count;
    smg_strvec_t      dll_calls;
} smg_code_info_t;

typedef struct {
    char           *setup;
    char            setup_sha256[65];
    char           *installer;
    char           *cache_key;
    char           *inno_version;
    char           *app_name;
    smg_verdict_t   verdict;
    smg_finding_t  *findings;
    size_t          finding_count;
    smg_run_info_t *run_entries;
    size_t          run_count;
    smg_reg_info_t *registry;
    size_t          registry_count;
    smg_comp_info_t *components;
    size_t          component_count;
    smg_embedded_t *embedded;
    size_t          embedded_count;
    smg_code_info_t code;
    smg_engine_t    clamav;
    smg_engine_t    yara;
    bool            online;
    smg_strvec_t    blind_spots;
    char           *extracted_to;
} smg_scan_report_t;

void        smg_scan_report_free(smg_scan_report_t *r);
const char *smg_severity_json_str(smg_severity_t s);
const char *smg_severity_debug_str(smg_severity_t s);
const char *smg_verdict_json_str(smg_verdict_t v);
const char *smg_verdict_debug_str(smg_verdict_t v);

/* Helpers reused by native, install, plan, audit */
char     *smg_scan_safe_name(size_t index, const char *destination);
char     *smg_scan_cache_key(void);
void      smg_scan_analyse_components(const smg_inno_t *inno, smg_comp_info_t **out_arr, size_t *out_cnt);
void      smg_scan_lookup_online(smg_embedded_t *items, size_t count, const char *setup_sha,
                                 smg_finding_t **findings, size_t *finding_count);

/* Serialization & parsing */
yyjson_mut_doc *smg_scan_report_to_json(const smg_scan_report_t *r);
smg_err_t       smg_scan_report_from_json(yyjson_val *root, smg_scan_report_t *out);
char           *smg_scan_summary(const smg_scan_report_t *r);
char           *smg_scan_markdown(const smg_scan_report_t *r);

/* Core scan operations */
smg_err_t smg_scan_collect_in(const char *setup_path, bool online, const char *extract_root_opt, smg_scan_report_t *out);
bool      smg_scan_cached(const char *setup_path, smg_scan_report_t *out);
smg_err_t smg_scan_persist(const smg_scan_report_t *r, char **out_report_path);

/* CLI entry points for `smg scan ...` and `smg rules ...` */
smg_err_t smg_scan_cli(int argc, char **argv);
smg_err_t smg_rules_cli(int argc, char **argv);

#endif /* SMG_SCAN_H */
