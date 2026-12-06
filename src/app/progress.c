/* SPDX-License-Identifier: GPL-3.0-only */
#include "app/progress.h"

#include <math.h>
#include <pthread.h>

static pthread_mutex_t g_emit_mu = PTHREAD_MUTEX_INITIALIZER;

void smg_progress_init(smg_progress_t *p, bool json_enabled) {
    memset(p, 0, sizeof(*p));
    p->json_enabled = json_enabled;
    p->start_ms = smg_now_mono_ms();
    p->last_mark_ms = p->start_ms;
}

void smg_progress_free(smg_progress_t *p) {
    if (!p) return;
    free(p->current_phase);
    for (size_t i = 0; i < p->timing_count; i++) {
        free(p->timings[i].phase);
    }
    free(p->timings);
    memset(p, 0, sizeof(*p));
}

void smg_progress_mark(smg_progress_t *p, const char *phase) {
    if (!p) return;
    uint64_t now = smg_now_mono_ms();
    if (p->current_phase && strcmp(p->current_phase, "fin") != 0) {
        double secs = (double)(now - p->last_mark_ms) / 1000.0;
        secs = round(secs * 10.0) / 10.0;
        smg_timing_entry_t *nt = realloc(p->timings, (p->timing_count + 1) * sizeof(*nt));
        if (nt) {
            p->timings = nt;
            p->timings[p->timing_count++] = (smg_timing_entry_t){
                .phase = p->current_phase,
                .seconds = secs
            };
            p->current_phase = NULL;
        }
    }
    free(p->current_phase);
    p->current_phase = phase ? smg_strdup(phase) : NULL;
    p->last_mark_ms = now;
}

void smg_progress_finish_phase(smg_progress_t *p) {
    smg_progress_mark(p, "fin");
}

void smg_progress_emit_doc(const smg_progress_t *p, yyjson_mut_doc *doc) {
    if (!p || !p->json_enabled || !doc) return;
    size_t len = 0;
    char *s = yyjson_mut_write(doc, YYJSON_WRITE_NOFLAG, &len);
    if (!s) return;
    pthread_mutex_lock(&g_emit_mu);
    fwrite(s, 1, len, stdout);
    fputc('\n', stdout);
    fflush(stdout);
    pthread_mutex_unlock(&g_emit_mu);
    free(s);
}

void smg_progress_step(smg_progress_t *p, int n, int total, const char *label) {
    smg_progress_mark(p, label);
    if (!p || !p->json_enabled) return;
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_str(doc, root, "event", "step");
    yyjson_mut_obj_add_int(doc, root, "n", n);
    yyjson_mut_obj_add_int(doc, root, "total", total);
    yyjson_mut_obj_add_str(doc, root, "label", label ? label : "");
    smg_progress_emit_doc(p, doc);
    yyjson_mut_doc_free(doc);
}

void smg_progress_timing(const smg_progress_t *p, const char *phase, uint64_t ms) {
    if (!p || !p->json_enabled) return;
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_str(doc, root, "event", "timing");
    yyjson_mut_obj_add_str(doc, root, "phase", phase);
    yyjson_mut_obj_add_uint(doc, root, "ms", ms);
    smg_progress_emit_doc(p, doc);
    yyjson_mut_doc_free(doc);
}

void smg_progress_verified(const smg_progress_t *p, size_t files) {
    if (!p || !p->json_enabled) return;
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_str(doc, root, "event", "verified");
    yyjson_mut_obj_add_uint(doc, root, "files", (uint64_t)files);
    smg_progress_emit_doc(p, doc);
    yyjson_mut_doc_free(doc);
}

void smg_progress_error(const smg_progress_t *p, uint8_t code, const char *msg) {
    if (!p || !p->json_enabled) return;
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_str(doc, root, "event", "error");
    yyjson_mut_obj_add_uint(doc, root, "code", code);
    yyjson_mut_obj_add_str(doc, root, "message", msg ? msg : "");
    smg_progress_emit_doc(p, doc);
    yyjson_mut_doc_free(doc);
}

void smg_byte_progress_init(smg_byte_progress_t *bp, bool enabled, int step_n, uint64_t total_bytes) {
    bp->enabled = enabled;
    bp->step_n = step_n;
    bp->total_bytes = total_bytes;
    atomic_store(&bp->read_bytes, 0);
    atomic_store(&bp->next_ms, 0);
}

void smg_byte_progress_add(smg_byte_progress_t *bp, uint64_t delta, bool force) {
    if (!bp || !bp->enabled) return;
    uint64_t cur = atomic_fetch_add(&bp->read_bytes, delta) + delta;
    if (cur > bp->total_bytes) cur = bp->total_bytes;

    uint64_t now = smg_now_mono_ms();
    uint64_t next = atomic_load(&bp->next_ms);
    if (!force && now < next) return;
    if (!force && !atomic_compare_exchange_strong(&bp->next_ms, &next, now + 500)) return;
    if (force) atomic_store(&bp->next_ms, now + 500);

    pthread_mutex_lock(&g_emit_mu);
    printf("{\"event\":\"byte_progress\",\"n\":%d,\"read_bytes\":%llu,\"total_bytes\":%llu}\n",
           bp->step_n, (unsigned long long)cur, (unsigned long long)bp->total_bytes);
    fflush(stdout);
    pthread_mutex_unlock(&g_emit_mu);
}
