/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_SYS_H
#define SMG_SYS_H

#include "common/smg_types.h"

typedef struct {
    size_t   cpus;
    uint64_t total_ram;
    uint64_t available_ram;
} smg_resources_t;

smg_resources_t smg_resources_detect(void);
size_t          smg_workers_for_items(const smg_resources_t *r, size_t items);
size_t          smg_recommended_unpack_jobs(const smg_resources_t *r, uint64_t memory_limit);
uint64_t        smg_default_install_limit(void);

#endif /* SMG_SYS_H */
