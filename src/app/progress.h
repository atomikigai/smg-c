/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_PROGRESS_H
#define SMG_PROGRESS_H

#include "common/smg_types.h"
#include <stdatomic.h>
#include <yyjson.h>

typedef struct {
    char  *phase;
    double seconds;
} smg_timing_entry_t;

typedef struct {
    bool                 json_enabled;
    uint64_t             start_ms;
    uint64_t             last_mark_ms;
    char                *current_phase;
    smg_timing_entry_t  *timings;
    size_t               timing_count;
} smg_progress_t;

typedef struct {
    bool             enabled;
    int              step_n;
    uint64_t         total_bytes;
    _Atomic uint64_t read_bytes;
    _Atomic uint64_t next_ms;
} smg_byte_progress_t;

void smg_progress_init(smg_progress_t *p, bool json_enabled);
void smg_progress_free(smg_progress_t *p);
void smg_progress_mark(smg_progress_t *p, const char *phase);
void smg_progress_finish_phase(smg_progress_t *p);
void smg_progress_emit_doc(const smg_progress_t *p, yyjson_mut_doc *doc);
void smg_progress_step(smg_progress_t *p, int n, int total, const char *label);
void smg_progress_timing(const smg_progress_t *p, const char *phase, uint64_t ms);
void smg_progress_verified(const smg_progress_t *p, size_t files);
void smg_progress_error(const smg_progress_t *p, uint8_t code, const char *msg);

void smg_byte_progress_init(smg_byte_progress_t *bp, bool enabled, int step_n, uint64_t total_bytes);
void smg_byte_progress_add(smg_byte_progress_t *bp, uint64_t delta, bool force);

#endif /* SMG_PROGRESS_H */
