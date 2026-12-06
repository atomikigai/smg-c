/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_PASCALSCRIPT_H
#define SMG_PASCALSCRIPT_H

#include "common/smg_types.h"

typedef struct {
    char *file;
    char *section;
    char *key;
    char *value;
} smg_ini_write_t;

typedef struct {
    smg_strvec_t     externals;
    smg_strvec_t     dll_imports;
    smg_strvec_t     dll_calls;
    smg_strvec_t     literals;      /* all decoded string literals (UTF-8) */
    smg_strvec_t     archives;      /* {src}\*.bin in order, unique */
    smg_strvec_t     tool_archives; /* tool archives from ISArcExtract -> {tmp} */
    smg_ini_write_t *ini_writes;
    size_t           ini_write_count;
    size_t           instructions;
} smg_ps_analysis_t;

void      smg_ps_analysis_init(smg_ps_analysis_t *a);
void      smg_ps_analysis_free(smg_ps_analysis_t *a);
smg_err_t smg_ps_analyse(const uint8_t *blob, size_t len, smg_ps_analysis_t *out);

/* Shared Windows-1252 / UTF-16LE -> UTF-8 decoders */
char *smg_win1252_to_utf8(const uint8_t *src, size_t len);
char *smg_utf16le_to_utf8(const uint8_t *src, size_t byte_len);

#endif /* SMG_PASCALSCRIPT_H */
