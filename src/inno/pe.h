/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_PE_H
#define SMG_PE_H

#include "common/smg_types.h"

/* Find an RT_RCDATA (type 10) resource by integer ID in a PE32/PE32+ image.
 * Returns true if found, setting *out_offset and *out_size relative to start of PE bytes. */
bool smg_pe_find_rcdata(const uint8_t *pe, size_t len, uint32_t res_id,
                        uint64_t *out_offset, uint32_t *out_size);

/* Extract icon group from PE into a Windows .ico byte buffer.
 * Returns true if an icon was extracted. */
bool smg_pe_extract_ico(const uint8_t *pe, size_t len, smg_buf_t *out_ico);

/* Convert largest image in a Windows .ico buffer into a valid PNG buffer.
 * Returns true if PNG bytes were written into out_png. */
bool smg_ico_largest_png(const uint8_t *ico, size_t len, smg_buf_t *out_png);

/* Check if buffer begins with valid PE header ("MZ" + e_lfanew -> "PE\0\0") */
bool smg_pe_is_valid_header(const uint8_t *pe, size_t len);

/* Check if file is a Wine builtin DLL (first 2 bytes "MZ", bytes 64..80 == "Wine builtin DLL") */
bool smg_pe_is_wine_builtin(const char *path);

/* Check if file is a native Windows DLL (starts with "MZ" and NOT Wine builtin) */
bool smg_pe_is_native_dll(const char *path);

#endif /* SMG_PE_H */
