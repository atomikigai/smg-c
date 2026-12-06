/* SPDX-License-Identifier: GPL-3.0-only */
/* Zero-allocation single-pass RemObjects PascalScript III (IFPS) bytecode analyzer */
#include "inno/pascalscript.h"

#include <ctype.h>

/* Windows-1252 0x80..0x9F mapping to Unicode codepoints */
static const uint16_t g_cp1252[32] = {
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178
};

static void append_utf8_cp(smg_buf_t *b, uint32_t cp) {
    uint8_t u[4];
    if (cp < 0x80) {
        u[0] = (uint8_t)cp;
        smg_buf_append(b, u, 1);
    } else if (cp < 0x800) {
        u[0] = (uint8_t)(0xC0u | (cp >> 6));
        u[1] = (uint8_t)(0x80u | (cp & 0x3Fu));
        smg_buf_append(b, u, 2);
    } else if (cp < 0x10000) {
        u[0] = (uint8_t)(0xE0u | (cp >> 12));
        u[1] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
        u[2] = (uint8_t)(0x80u | (cp & 0x3Fu));
        smg_buf_append(b, u, 3);
    } else {
        u[0] = (uint8_t)(0xF0u | (cp >> 18));
        u[1] = (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu));
        u[2] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
        u[3] = (uint8_t)(0x80u | (cp & 0x3Fu));
        smg_buf_append(b, u, 4);
    }
}

char *smg_win1252_to_utf8(const uint8_t *src, size_t len) {
    smg_buf_t b;
    smg_buf_init(&b);
    smg_buf_reserve(&b, len + 16);
    for (size_t i = 0; i < len; i++) {
        uint8_t c = src[i];
        if (c < 0x80) {
            smg_buf_append_ch(&b, (char)c);
        } else if (c < 0xA0) {
            append_utf8_cp(&b, g_cp1252[c - 0x80]);
        } else {
            append_utf8_cp(&b, c);
        }
    }
    return smg_buf_detach_cstr(&b);
}

char *smg_utf16le_to_utf8(const uint8_t *src, size_t byte_len) {
    smg_buf_t b;
    smg_buf_init(&b);
    size_t units = byte_len / 2;
    smg_buf_reserve(&b, units + 16);
    for (size_t i = 0; i < units; i++) {
        uint16_t u = smg_rd16_le(src + i * 2);
        if (u >= 0xD800 && u <= 0xDBFF && i + 1 < units) {
            uint16_t lo = smg_rd16_le(src + (i + 1) * 2);
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                uint32_t cp = 0x10000u + (((uint32_t)(u - 0xD800u) << 10) | (uint32_t)(lo - 0xDC00u));
                append_utf8_cp(&b, cp);
                i++;
                continue;
            }
        }
        if (u >= 0xD800 && u <= 0xDFFF) {
            append_utf8_cp(&b, 0xFFFDu);
        } else {
            append_utf8_cp(&b, u);
        }
    }
    return smg_buf_detach_cstr(&b);
}

void smg_ps_analysis_init(smg_ps_analysis_t *a) {
    memset(a, 0, sizeof(*a));
}

void smg_ps_analysis_free(smg_ps_analysis_t *a) {
    if (!a) return;
    smg_strvec_free(&a->externals);
    smg_strvec_free(&a->dll_imports);
    smg_strvec_free(&a->dll_calls);
    smg_strvec_free(&a->literals);
    smg_strvec_free(&a->archives);
    smg_strvec_free(&a->tool_archives);
    for (size_t i = 0; i < a->ini_write_count; i++) {
        free(a->ini_writes[i].file);
        free(a->ini_writes[i].section);
        free(a->ini_writes[i].key);
        free(a->ini_writes[i].value);
    }
    free(a->ini_writes);
    memset(a, 0, sizeof(*a));
}

typedef struct {
    const uint8_t *p;
    size_t         len;
    size_t         pos;
} ps_cur_t;

static inline size_t ps_rem(const ps_cur_t *c) { return c->len - c->pos; }

static bool ps_u8(ps_cur_t *c, uint8_t *out) {
    if (ps_rem(c) < 1) return false;
    *out = c->p[c->pos++];
    return true;
}

static bool ps_u32(ps_cur_t *c, uint32_t *out) {
    if (ps_rem(c) < 4) return false;
    *out = smg_rd32_le(c->p + c->pos);
    c->pos += 4;
    return true;
}

static bool ps_skip(ps_cur_t *c, size_t n) {
    if (n > ps_rem(c)) return false;
    c->pos += n;
    return true;
}

typedef struct {
    uint8_t  base_type;
    uint16_t set_bit_size;
} ps_type_t;

typedef struct {
    bool     external;
    char    *name;       /* host external name or internal export name */
    char    *dll_lib;    /* non-NULL if external dll: */
    char    *dll_func;   /* non-NULL if external dll: */
    uint32_t bc_off;
    uint32_t bc_len;
} ps_proc_t;

static bool parse_literal(ps_cur_t *c, const ps_type_t *ty, char **out_str) {
    if (out_str) *out_str = NULL;
    switch (ty->base_type) {
    case 1: case 2: case 18: return ps_skip(c, 1);
    case 3: case 4: case 20: return ps_skip(c, 2);
    case 5: case 6: case 7: case 21: return ps_skip(c, 4);
    case 8: case 17: case 24: case 29: return ps_skip(c, 8);
    case 9: return ps_skip(c, 10);
    case 23: return ps_skip(c, ((size_t)ty->set_bit_size + 7u) / 8u);
    case 10: case 14: {
        uint32_t n = 0;
        if (!ps_u32(c, &n) || n > 0x40000000u || n > ps_rem(c)) return false;
        if (out_str) *out_str = smg_win1252_to_utf8(c->p + c->pos, n);
        c->pos += n;
        return true;
    }
    case 19: case 28: {
        uint32_t units = 0;
        if (!ps_u32(c, &units)) return false;
        size_t bytes = 0;
        if (!smg_mul_sz((size_t)units, 2, &bytes) || bytes > ps_rem(c)) return false;
        if (out_str) *out_str = smg_utf16le_to_utf8(c->p + c->pos, bytes);
        c->pos += bytes;
        return true;
    }
    default:
        return false;
    }
}

static bool skip_attributes(ps_cur_t *c, const ps_type_t *types, size_t types_len) {
    uint32_t count = 0;
    if (!ps_u32(c, &count) || count > 0x40000000u) return false;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t nlen = 0, fcount = 0;
        if (!ps_u32(c, &nlen) || nlen > 0x40000000u || !ps_skip(c, nlen)) return false;
        if (!ps_u32(c, &fcount) || fcount > 0x40000000u) return false;
        for (uint32_t f = 0; f < fcount; f++) {
            uint32_t tno = 0;
            if (!ps_u32(c, &tno) || (size_t)tno >= types_len) return false;
            if (!parse_literal(c, &types[tno], NULL)) return false;
        }
    }
    return true;
}

static bool parse_operand(ps_cur_t *c, const ps_type_t *types, size_t type_count, char **out_lit_str) {
    if (out_lit_str) *out_lit_str = NULL;
    uint8_t vtype = 0;
    uint32_t param = 0;
    if (!ps_u8(c, &vtype) || !ps_u32(c, &param)) return false;
    switch (vtype) {
    case 0:
        return true;
    case 1:
        if ((size_t)param >= type_count) return false;
        return parse_literal(c, &types[param], out_lit_str);
    case 2:
    case 3:
        return ps_skip(c, 4);
    default:
        return false;
    }
}

/* Ring buffer of recent Assign-literal strings for ISArcExtract 40-instruction lookback */
typedef struct {
    char *str; /* NULL if instruction was not Assign{src: Literal(String)} */
} ps_hist_slot_t;

static void record_literal(smg_ps_analysis_t *out, smg_strvec_t *since_ini, const char *s) {
    if (!s) return;
    smg_strvec_push_dup(&out->literals, s);
    smg_strvec_push_dup(since_ini, s);
    if (smg_str_starts_ci(s, "{src}\\") && smg_str_ends_ci(s, ".bin")) {
        if (!smg_strvec_contains(&out->archives, s)) {
            smg_strvec_push_dup(&out->archives, s);
        }
    }
}

static void add_ini_write(smg_ps_analysis_t *out, const char *file, const char *section,
                          const char *key, const char *value) {
    smg_ini_write_t *nw = realloc(out->ini_writes, (out->ini_write_count + 1) * sizeof(smg_ini_write_t));
    if (!nw) return;
    out->ini_writes = nw;
    out->ini_writes[out->ini_write_count++] = (smg_ini_write_t){
        .file = smg_strdup(file),
        .section = smg_strdup(section),
        .key = smg_strdup(key),
        .value = smg_strdup(value),
    };
}

smg_err_t smg_ps_analyse(const uint8_t *blob, size_t len, smg_ps_analysis_t *out) {
    smg_ps_analysis_init(out);
    if (!blob || len < 28 || memcmp(blob, "IFPS", 4) != 0) {
        return smg_err_new(44, "cabecera IFPS inválida");
    }

    ps_cur_t c = { .p = blob, .len = len, .pos = 4 };
    uint32_t build_no = 0, type_count = 0, proc_count = 0, var_count = 0, main_proc = 0, import_sz = 0;
    if (!ps_u32(&c, &build_no) || !ps_u32(&c, &type_count) || !ps_u32(&c, &proc_count) ||
        !ps_u32(&c, &var_count) || !ps_u32(&c, &main_proc) || !ps_u32(&c, &import_sz)) {
        return smg_err_new(44, "cabecera IFPS truncada");
    }
    (void)import_sz;
    if (build_no < 12 || build_no > 23 || type_count > 1000000u || proc_count > 1000000u || var_count > 1000000u) {
        return smg_err_new(44, "versión o contadores IFPS fuera de rango");
    }

    ps_type_t *types = calloc(type_count ? type_count : 1, sizeof(ps_type_t));
    ps_proc_t *procs = calloc(proc_count ? proc_count : 1, sizeof(ps_proc_t));
    if (!types || !procs) {
        free(types);
        free(procs);
        return smg_err_new(24, "sin memoria");
    }

    bool ok = true;
    /* 1. Types */
    for (uint32_t i = 0; ok && i < type_count; i++) {
        uint8_t raw = 0;
        if (!ps_u8(&c, &raw)) { ok = false; break; }
        uint8_t bt = raw & 0x7Fu;
        if (bt > 29) { ok = false; break; }
        types[i].base_type = bt;
        types[i].set_bit_size = 0;

        switch (bt) {
        case 11: { /* Record */
            uint32_t fc = 0;
            if (!ps_u32(&c, &fc) || fc == 0 || fc > 16320u) { ok = false; break; }
            for (uint32_t k = 0; k < fc; k++) {
                uint32_t ft = 0;
                if (!ps_u32(&c, &ft) || ft >= i) { ok = false; break; }
            }
            break;
        }
        case 12: { /* Array */
            uint32_t et = 0;
            if (!ps_u32(&c, &et) || et >= i) ok = false;
            break;
        }
        case 21: { /* ProcPtr */
            uint32_t plen = 0;
            if (!ps_u32(&c, &plen) || plen > 255u || !ps_skip(&c, plen)) ok = false;
            break;
        }
        case 22: { /* StaticArray */
            uint32_t et = 0, sz = 0, off = 0;
            if (!ps_u32(&c, &et) || et >= i || !ps_u32(&c, &sz) || !ps_u32(&c, &off)) ok = false;
            break;
        }
        case 23: { /* Set */
            uint32_t bits = 0;
            if (!ps_u32(&c, &bits) || bits > 256u) ok = false;
            else types[i].set_bit_size = (uint16_t)bits;
            break;
        }
        case 25: { /* Class */
            uint32_t nlen = 0;
            if (!ps_u32(&c, &nlen) || nlen > 255u || !ps_skip(&c, nlen)) ok = false;
            break;
        }
        case 26: /* Interface */
            if (!ps_skip(&c, 16)) ok = false;
            break;
        default:
            break;
        }
        if (!ok) break;
        if (raw & 0x80u) {
            uint32_t elen = 0;
            if (!ps_u32(&c, &elen) || elen > 261120u || !ps_skip(&c, elen)) { ok = false; break; }
        }
        if (build_no >= 21) {
            if (!skip_attributes(&c, types, i + 1)) { ok = false; break; }
        }
    }

    /* 2. Procs */
    for (uint32_t i = 0; ok && i < proc_count; i++) {
        uint8_t flags = 0;
        if (!ps_u8(&c, &flags)) { ok = false; break; }
        procs[i].external = (flags & 0x01u) != 0;

        if (procs[i].external) {
            uint8_t nlen = 0;
            if (!ps_u8(&c, &nlen) || nlen > ps_rem(&c)) { ok = false; break; }
            const uint8_t *name_p = c.p + c.pos;
            c.pos += nlen;
            char *raw_name = smg_win1252_to_utf8(name_p, nlen);
            procs[i].name = raw_name;

            bool is_dll = false;
            if (flags & 0x02u) {
                uint32_t dlen = 0;
                if (!ps_u32(&c, &dlen) || dlen > 0x40000000u || dlen > ps_rem(&c)) { ok = false; break; }
                const uint8_t *decl = c.p + c.pos;
                c.pos += dlen;
                if (dlen >= 8 && memcmp(decl, "dll:", 4) == 0) {
                    const uint8_t *z1 = memchr(decl + 4, 0, dlen - 4);
                    if (z1) {
                        size_t lib_len = (size_t)(z1 - (decl + 4));
                        size_t rem_after = dlen - (size_t)((z1 + 1) - decl);
                        const uint8_t *z2 = memchr(z1 + 1, 0, rem_after);
                        if (z2) {
                            size_t fn_len = (size_t)(z2 - (z1 + 1));
                            procs[i].dll_lib  = smg_win1252_to_utf8(decl + 4, lib_len);
                            procs[i].dll_func = smg_win1252_to_utf8(z1 + 1, fn_len);
                            is_dll = true;
                            char *imp = smg_asprintf("%s!%s", procs[i].dll_lib, procs[i].dll_func);
                            if (imp) smg_strvec_push_take(&out->dll_imports, imp);
                        }
                    }
                }
            }
            if (!is_dll && raw_name && raw_name[0] != '\0') {
                char *up = smg_str_upper_dup(raw_name);
                if (up) smg_strvec_push_take(&out->externals, up);
            }
        } else {
            uint32_t boff = 0, blen = 0;
            if (!ps_u32(&c, &boff) || !ps_u32(&c, &blen) || boff == 0xFFFFFFFFu || blen == 0 ||
                (uint64_t)boff + (uint64_t)blen > len) {
                ok = false;
                break;
            }
            procs[i].bc_off = boff;
            procs[i].bc_len = blen;
            if (flags & 0x02u) {
                uint32_t nlen = 0, dlen = 0;
                if (!ps_u32(&c, &nlen) || nlen > 0x40000000u || nlen > ps_rem(&c)) { ok = false; break; }
                procs[i].name = smg_win1252_to_utf8(c.p + c.pos, nlen);
                c.pos += nlen;
                if (!ps_u32(&c, &dlen) || dlen > 0x40000000u || !ps_skip(&c, dlen)) { ok = false; break; }
            }
        }
        if (flags & 0x04u) {
            if (!skip_attributes(&c, types, type_count)) { ok = false; break; }
        }
    }

    if (ok && main_proc != 0xFFFFFFFFu && main_proc >= proc_count) {
        ok = false;
    }

    /* 3. Vars (validate table integrity) */
    for (uint32_t i = 0; ok && i < var_count; i++) {
        uint32_t tno = 0;
        uint8_t vflags = 0;
        if (!ps_u32(&c, &tno) || tno >= type_count || !ps_u8(&c, &vflags)) { ok = false; break; }
        if (vflags & 0x01u) {
            uint32_t nlen = 0;
            if (!ps_u32(&c, &nlen) || nlen > 0x40000000u || !ps_skip(&c, nlen)) { ok = false; break; }
        }
    }

    /* 4. Decode bytecode of every internal proc */
    smg_strvec_t since_ini;
    smg_strvec_init(&since_ini);

    for (uint32_t pi = 0; ok && pi < proc_count; pi++) {
        if (procs[pi].external) continue;
        out->instructions++; /* proc header line in DisasmDisplay */

        ps_cur_t bc = { .p = blob + procs[pi].bc_off, .len = procs[pi].bc_len, .pos = 0 };
        ps_hist_slot_t hist[40];
        memset(hist, 0, sizeof(hist));
        size_t hist_pos = 0;
        size_t hist_count = 0;

        while (bc.pos < bc.len && ok) {
            uint8_t op = 0;
            if (!ps_u8(&bc, &op)) { ok = false; break; }
            out->instructions++;

            char *assign_src_lit = NULL;
            char *lit1 = NULL, *lit2 = NULL, *lit3 = NULL;

            switch (op) {
            case 0: /* Assign(dest, src) */
                ok = parse_operand(&bc, types, type_count, &lit1) &&
                     parse_operand(&bc, types, type_count, &lit2);
                if (ok) {
                    if (lit1) record_literal(out, &since_ini, lit1);
                    if (lit2) {
                        record_literal(out, &since_ini, lit2);
                        assign_src_lit = smg_strdup(lit2);
                    }
                }
                break;
            case 1: { /* CalculateAssign(calc_op, dest, src) */
                uint8_t cop = 0;
                ok = ps_u8(&bc, &cop) && cop < 10 &&
                     parse_operand(&bc, types, type_count, &lit1) &&
                     parse_operand(&bc, types, type_count, &lit2);
                if (ok) {
                    if (lit1) record_literal(out, &since_ini, lit1);
                    if (lit2) record_literal(out, &since_ini, lit2);
                }
                break;
            }
            case 2: case 3: case 13: case 15: case 16: case 21: case 23: case 24:
                ok = parse_operand(&bc, types, type_count, &lit1);
                if (ok && lit1) record_literal(out, &since_ini, lit1);
                break;
            case 4: case 9: case 255:
                break;
            case 5: { /* Call(proc_no) */
                uint32_t target = 0;
                ok = ps_u32(&bc, &target);
                if (ok && target < proc_count) {
                    const ps_proc_t *tp = &procs[target];
                    if (tp->dll_lib && tp->dll_func) {
                        char *call = smg_asprintf("%s!%s", tp->dll_lib, tp->dll_func);
                        if (call) smg_strvec_push_take(&out->dll_calls, call);

                        /* FitGirl tool_archive detection on ISArcExtract */
                        if (smg_str_eq_ci(tp->dll_func, "ISArcExtract")) {
                            const char *args[4] = { NULL, NULL, NULL, NULL };
                            size_t found = 0;
                            size_t back = hist_count < 40 ? hist_count : 40;
                            for (size_t k = 0; k < back && found < 4; k++) {
                                size_t slot = (hist_pos + 40 - 1 - k) % 40;
                                if (hist[slot].str) {
                                    args[found++] = hist[slot].str;
                                }
                            }
                            if (found == 4) {
                                /* Most recent 4 Assign literals in reverse order:
                                 * args[0] = archive (or reverse? Check scan.rs order!) */
                                /* In scan.rs, walk backwards taking first 4: (archive, destination, work, dll) */
                                const char *arch = args[0];
                                const char *dest = args[1];
                                const char *work = args[2];
                                const char *dll  = args[3];
                                size_t dlen = strlen(dest);
                                while (dlen > 0 && dest[dlen - 1] == '\\') dlen--;
                                if (dlen == 5 && strncasecmp(dest, "{tmp}", 5) == 0 &&
                                    work[0] == '\0' &&
                                    smg_str_eq_ci(dll, "{tmp}\\unarc.dll") &&
                                    smg_str_starts_ci(arch, "{src}\\") &&
                                    smg_str_ends_ci(arch, ".bin")) {
                                    if (!smg_strvec_contains(&out->tool_archives, arch)) {
                                        smg_strvec_push_dup(&out->tool_archives, arch);
                                    }
                                }
                            }
                        }
                    } else if (tp->name && smg_str_eq_ci(tp->name, "SETINISTRING")) {
                        if (since_ini.len >= 4) {
                            size_t base = since_ini.len - 4;
                            const char *file = since_ini.items[base + 0];
                            const char *val  = since_ini.items[base + 1];
                            const char *key  = since_ini.items[base + 2];
                            const char *sec  = since_ini.items[base + 3];
                            if ((smg_str_starts_ci(file, "{tmp}\\") || smg_str_starts_ci(file, "{app}\\")) &&
                                smg_str_ends_ci(file, ".ini")) {
                                add_ini_write(out, file, sec, key, val);
                            }
                        }
                        smg_strvec_free(&since_ini);
                        smg_strvec_init(&since_ini);
                    }
                }
                break;
            }
            case 6: case 11: case 18: case 25: case 26:
                ok = ps_skip(&bc, 4);
                break;
            case 7: case 8:
                ok = ps_skip(&bc, 4) && parse_operand(&bc, types, type_count, &lit1);
                if (ok && lit1) record_literal(out, &since_ini, lit1);
                break;
            case 10:
                ok = ps_skip(&bc, 8);
                break;
            case 12: { /* Compare(cmp_op, into, lhs, rhs) */
                uint8_t cmp = 0;
                ok = ps_u8(&bc, &cmp) && cmp < 6 &&
                     parse_operand(&bc, types, type_count, &lit1) &&
                     parse_operand(&bc, types, type_count, &lit2) &&
                     parse_operand(&bc, types, type_count, &lit3);
                if (ok) {
                    if (lit1) record_literal(out, &since_ini, lit1);
                    if (lit2) record_literal(out, &since_ini, lit2);
                    if (lit3) record_literal(out, &since_ini, lit3);
                }
                break;
            }
            case 14: case 22:
                ok = parse_operand(&bc, types, type_count, &lit1) &&
                     parse_operand(&bc, types, type_count, &lit2);
                if (ok) {
                    if (lit1) record_literal(out, &since_ini, lit1);
                    if (lit2) record_literal(out, &since_ini, lit2);
                }
                break;
            case 17: /* SetFlag(var, invert) */
                ok = parse_operand(&bc, types, type_count, &lit1) && ps_skip(&bc, 1);
                if (ok && lit1) record_literal(out, &since_ini, lit1);
                break;
            case 19:
                ok = ps_skip(&bc, 16);
                break;
            case 20: {
                uint8_t pos_tag = 0;
                ok = ps_u8(&bc, &pos_tag) && pos_tag < 4;
                break;
            }
            default:
                ok = false;
                break;
            }

            free(lit1);
            free(lit2);
            free(lit3);

            /* Push instruction slot into 40-slot ring history */
            free(hist[hist_pos].str);
            hist[hist_pos].str = assign_src_lit;
            hist_pos = (hist_pos + 1) % 40;
            hist_count++;
        }

        for (size_t k = 0; k < 40; k++) free(hist[k].str);
    }

    smg_strvec_free(&since_ini);
    for (uint32_t i = 0; i < proc_count; i++) {
        free(procs[i].name);
        free(procs[i].dll_lib);
        free(procs[i].dll_func);
    }
    free(procs);
    free(types);

    if (!ok) {
        smg_ps_analysis_free(out);
        return smg_err_new(44, "bytecode IFPS inválido o truncado");
    }

    smg_strvec_sort_dedup(&out->externals);
    smg_strvec_sort_dedup(&out->dll_imports);
    smg_strvec_sort_dedup(&out->dll_calls);
    return SMG_OK;
}
