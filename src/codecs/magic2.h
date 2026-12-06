/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_MAGIC2_H
#define SMG_MAGIC2_H

#include "common/smg_types.h"

typedef struct {
    uint64_t records;
    uint32_t prelude_size;
    uint32_t largest_record;
} smg_magic2_info_t;

smg_err_t smg_magic2_inspect_file(const char *path,
                                  uint64_t offset,
                                  bool has_length,
                                  uint64_t length,
                                  smg_magic2_info_t *out);

#endif /* SMG_MAGIC2_H */
