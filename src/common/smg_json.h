/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_JSON_H
#define SMG_JSON_H

#include "common/smg_types.h"
#include <yyjson.h>

/* Read JSON file into immutable yyjson_doc (errors mapped cleanly: IO 24-27, bad JSON 23) */
smg_err_t smg_json_read_file(const char *path, yyjson_doc **out_doc);

/* Atomically write mutable yyjson_mut_doc (compact or pretty) */
smg_err_t smg_json_write_file(const char *path, yyjson_mut_doc *doc, bool pretty);

/* Print mutable doc to stdout (+ trailing '\n'), returns EPIPE on broken pipe */
smg_err_t smg_json_print_stdout(yyjson_mut_doc *doc, bool pretty);

/* Convenience getters on immutable yyjson_val */
const char *smg_json_get_str(yyjson_val *obj, const char *key);
bool        smg_json_get_bool(yyjson_val *obj, const char *key, bool def);
bool        smg_json_get_opt_bool(yyjson_val *obj, const char *key, bool *has_val, bool *val);
uint64_t    smg_json_get_u64(yyjson_val *obj, const char *key, uint64_t def);

#endif /* SMG_JSON_H */
