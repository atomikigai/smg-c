/* SPDX-License-Identifier: GPL-3.0-only */
#include "common/smg_json.h"
#include "common/smg_fs.h"

#include <errno.h>

smg_err_t smg_json_read_file(const char *path, yyjson_doc **out_doc) {
    *out_doc = NULL;
    smg_buf_t b;
    smg_err_t err = smg_read_file_cap(path, 64ULL * 1024ULL * 1024ULL, &b);
    if (!smg_is_ok(err)) return err;

    yyjson_read_err rerr;
    yyjson_doc *doc = yyjson_read_opts((char *)b.data, b.len, 0, NULL, &rerr);
    smg_buf_free(&b);
    if (!doc) {
        return smg_err_new(23, "metadatos inválidos en '%s': %s; revisa ese archivo JSON",
                           path, rerr.msg ? rerr.msg : "JSON inválido");
    }
    *out_doc = doc;
    return SMG_OK;
}

smg_err_t smg_json_write_file(const char *path, yyjson_mut_doc *doc, bool pretty) {
    yyjson_write_flag flags = pretty ? YYJSON_WRITE_PRETTY_TWO_SPACES : YYJSON_WRITE_NOFLAG;
    size_t len = 0;
    yyjson_write_err werr;
    char *json = yyjson_mut_write_opts(doc, flags, NULL, &len, &werr);
    if (!json) {
        return smg_err_new(24, "no se pudo serializar JSON para '%s': %s",
                           path, werr.msg ? werr.msg : "error");
    }
    smg_err_t err = smg_atomic_write(path, json, len, 0644);
    free(json);
    return err;
}

smg_err_t smg_json_print_stdout(yyjson_mut_doc *doc, bool pretty) {
    yyjson_write_flag flags = pretty ? YYJSON_WRITE_PRETTY_TWO_SPACES : YYJSON_WRITE_NOFLAG;
    size_t len = 0;
    yyjson_write_err werr;
    char *json = yyjson_mut_write_opts(doc, flags, NULL, &len, &werr);
    if (!json) {
        return smg_err_new(24, "no se pudo serializar JSON: %s", werr.msg ? werr.msg : "error");
    }
    size_t written = fwrite(json, 1, len, stdout);
    free(json);
    if (written != len || fputc('\n', stdout) == EOF || fflush(stdout) == EOF) {
        if (errno == EPIPE) return smg_err_epipe();
        return smg_err_io_bare(errno);
    }
    return SMG_OK;
}

const char *smg_json_get_str(yyjson_val *obj, const char *key) {
    if (!obj || !yyjson_is_obj(obj)) return NULL;
    yyjson_val *v = yyjson_obj_get(obj, key);
    return (v && yyjson_is_str(v)) ? yyjson_get_str(v) : NULL;
}

bool smg_json_get_bool(yyjson_val *obj, const char *key, bool def) {
    if (!obj || !yyjson_is_obj(obj)) return def;
    yyjson_val *v = yyjson_obj_get(obj, key);
    return (v && yyjson_is_bool(v)) ? yyjson_get_bool(v) : def;
}

bool smg_json_get_opt_bool(yyjson_val *obj, const char *key, bool *has_val, bool *val) {
    *has_val = false;
    *val = false;
    if (!obj || !yyjson_is_obj(obj)) return true;
    yyjson_val *v = yyjson_obj_get(obj, key);
    if (!v || yyjson_is_null(v)) return true;
    if (!yyjson_is_bool(v)) return false;
    *has_val = true;
    *val = yyjson_get_bool(v);
    return true;
}

uint64_t smg_json_get_u64(yyjson_val *obj, const char *key, uint64_t def) {
    if (!obj || !yyjson_is_obj(obj)) return def;
    yyjson_val *v = yyjson_obj_get(obj, key);
    if (!v || !yyjson_is_uint(v)) return def;
    return yyjson_get_uint(v);
}
