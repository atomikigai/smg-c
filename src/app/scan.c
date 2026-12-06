/* SPDX-License-Identifier: GPL-3.0-only */
#include "app/scan.h"
#include "common/smg_crypto.h"
#include "common/smg_fs.h"
#include "common/smg_json.h"
#include "common/smg_proc.h"
#include "common/smg_sys.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

static uint16_t zip_u16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t zip_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static smg_err_t extract_first_yar_from_zip(const char *zip_path, const char *yar_path) {
    smg_buf_t zbuf = { 0 };
    smg_err_t err = smg_read_file_cap(zip_path, 256ULL << 20, &zbuf);
    if (!smg_is_ok(err)) return err;
    uint8_t *data = zbuf.data;
    size_t len = zbuf.len;
    if (len < 22) {
        smg_buf_free(&zbuf);
        return smg_err_new(22, "zip inválido: demasiado pequeño");
    }

    size_t min_pos = len > 65557 ? len - 65557 : 0;
    size_t eocd = SIZE_MAX;
    for (size_t p = len - 22; ; p--) {
        if (zip_u32(data + p) == 0x06054b50u) {
            uint16_t clen = zip_u16(data + p + 20);
            if (p + 22 + clen == len) { eocd = p; break; }
        }
        if (p == min_pos) break;
    }
    if (eocd == SIZE_MAX) {
        smg_buf_free(&zbuf);
        return smg_err_new(22, "zip inválido: sin directorio central");
    }

    uint16_t entries = zip_u16(data + eocd + 10);
    uint32_t cd_size = zip_u32(data + eocd + 12);
    uint32_t cd_off = zip_u32(data + eocd + 16);
    if ((uint64_t)cd_off + cd_size > len) {
        smg_buf_free(&zbuf);
        return smg_err_new(22, "zip inválido: directorio central truncado");
    }

    size_t pos = cd_off;
    size_t cd_end = (size_t)cd_off + cd_size;
    for (uint16_t i = 0; i < entries && pos + 46 <= cd_end; i++) {
        if (zip_u32(data + pos) != 0x02014b50u) break;
        uint16_t method = zip_u16(data + pos + 10);
        uint32_t want_crc = zip_u32(data + pos + 16);
        uint32_t comp_sz = zip_u32(data + pos + 20);
        uint32_t uncomp_sz = zip_u32(data + pos + 24);
        uint16_t nlen = zip_u16(data + pos + 28);
        uint16_t elen = zip_u16(data + pos + 30);
        uint16_t clen = zip_u16(data + pos + 32);
        uint32_t lhoff = zip_u32(data + pos + 42);
        if (pos + 46 + nlen + elen + clen > cd_end) break;

        char *name = (char *)malloc((size_t)nlen + 1);
        if (!name) { smg_buf_free(&zbuf); return smg_err_new(1, "sin memoria"); }
        memcpy(name, data + pos + 46, nlen);
        name[nlen] = '\0';
        bool is_yar = smg_str_ends_ci(name, ".yar");
        free(name);
        pos += (size_t)46 + nlen + elen + clen;

        if (!is_yar) continue;
        if ((uint64_t)lhoff + 30 > len || zip_u32(data + lhoff) != 0x04034b50u) {
            smg_buf_free(&zbuf);
            return smg_err_new(22, "zip inválido: cabecera local corrupta");
        }
        uint16_t lh_nlen = zip_u16(data + lhoff + 26);
        uint16_t lh_elen = zip_u16(data + lhoff + 28);
        uint64_t data_off = (uint64_t)lhoff + 30 + lh_nlen + lh_elen;
        if (data_off + comp_sz > len) {
            smg_buf_free(&zbuf);
            return smg_err_new(22, "zip inválido: entrada truncada");
        }

        int out_fd = open(yar_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (out_fd < 0) {
            int e = errno;
            smg_buf_free(&zbuf);
            return smg_err_io("crear .yar", yar_path, e);
        }

        smg_crc32_t crc;
        smg_crc32_init(&crc, SMG_CRC_IEEE);
        uint64_t written = 0;
        if (method == 0) {
            err = smg_write_all_fd(out_fd, data + data_off, comp_sz);
            smg_crc32_update(&crc, data + data_off, comp_sz);
            written = comp_sz;
        } else if (method == 8) {
            z_stream zs;
            memset(&zs, 0, sizeof(zs));
            zs.next_in = data + data_off;
            zs.avail_in = comp_sz;
            if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
                err = smg_err_new(22, "zip inválido: inflateInit2 falló");
            } else {
                uint8_t out_buf[65536];
                for (;;) {
                    zs.next_out = out_buf;
                    zs.avail_out = (uInt)sizeof(out_buf);
                    int zrc = inflate(&zs, Z_NO_FLUSH);
                    size_t produced = sizeof(out_buf) - zs.avail_out;
                    if (produced > 0) {
                        smg_crc32_update(&crc, out_buf, produced);
                        written += produced;
                        err = smg_write_all_fd(out_fd, out_buf, produced);
                        if (!smg_is_ok(err)) break;
                    }
                    if (zrc == Z_STREAM_END) break;
                    if (zrc != Z_OK) {
                        err = smg_err_new(22, "zip inválido: error DEFLATE (%d)", zrc);
                        break;
                    }
                }
                inflateEnd(&zs);
            }
        } else {
            err = smg_err_new(22, "zip inválido: método no soportado (%u)", (unsigned)method);
        }

        close(out_fd);
        smg_buf_free(&zbuf);
        if (smg_is_ok(err) && (smg_crc32_final(&crc) != want_crc || written != uncomp_sz)) {
            return smg_err_new(22, "zip inválido: CRC o tamaño no coinciden");
        }
        return err;
    }

    smg_buf_free(&zbuf);
    return smg_err_new(22, "el zip no contiene .yar");
}

static const char *const RED_PATTERNS[] = {
    "powershell", "pwsh", "schtasks", "sc create", "sc config", "sc.exe",
    "netsh", "reg add", "reg.exe", "regedit", "bitsadmin", "certutil",
    "mshta", "wscript", "cscript", "rundll32", "regsvr32", "vssadmin",
    "bcdedit", "wmic", "add-mppreference", "set-mppreference", "exclusionpath",
    "invoke-webrequest", "downloadstring", "frombase64string", "curl ",
    "wget ", "attrib +h", "takeown", "icacls", "net user", "net localgroup"
};

static const char *const RED_KEYS[] = {
    "\\currentversion\\run", "\\currentversion\\runonce", "\\currentversion\\policies",
    "\\system\\currentcontrolset\\services", "\\currentversion\\winlogon",
    "\\windows defender", "\\appinit_dlls", "\\image file execution options",
    "\\shellexecutehooks", "\\shellserviceobjectdelayload",
    "\\explorer\\browser helper objects", "\\currentversion\\explorer\\shell folders",
    "\\environment"
};

static const char *const KNOWN_HOSTS[] = {
    "download.microsoft.com", "download.visualstudio.microsoft.com", "go.microsoft.com",
    "aka.ms", "us.download.nvidia.com", "bit.ly", "fitgirl-repacks.site",
    "en.riotpixels.com", "ru.riotpixels.com", "riotpixels.com",
    "jrsoftware.org", "mitrichsoftware.wordpress.com"
};

static const char *const TEXT_EXTENSIONS[] = {
    "cmd", "bat", "ps1", "psm1", "vbs", "vbe", "js", "jse",
    "wsf", "hta", "reg", "inf", "ini", "txt", "lnk", "url"
};

static const char *const REDIST_HINTS[] = {
    "vc_", "vcredist", "vc_redist", "directx", "dxweb", "dotnet", "netfx",
    "physx", "xna", "openal", "redist", "download", "скачать", "update directx"
};

static const char *const DANGEROUS_EXTERNALS[] = {
    "EXEC", "EXECASORIGINALUSER", "SHELLEXEC", "SHELLEXECASORIGINALUSER",
    "REGWRITESTRINGVALUE", "REGWRITEEXPANDSTRINGVALUE", "REGWRITEDWORDVALUE",
    "REGWRITEBINARYVALUE", "REGWRITEMULTISTRINGVALUE", "CREATESHELLLINK",
    "SAVESTRINGTOFILE", "SAVESTRINGSTOFILE"
};

static const char *const SYS_DLL_PREFIXES[] = {
    "advapi32", "ws2_32", "wininet", "urlmon", "ntdll"
};

static const char *const YARA_RED_TAGS[] = {
    "MAL_", "APT_", "CRIME_", "RANSOM", "TROJAN", "BACKDOOR", "STEALER", "MINER"
};

const char *smg_severity_json_str(smg_severity_t s) {
    return s == SMG_SEV_ROJO ? "rojo" : (s == SMG_SEV_REVISAR ? "revisar" : "info");
}
const char *smg_severity_debug_str(smg_severity_t s) {
    return s == SMG_SEV_ROJO ? "Rojo" : (s == SMG_SEV_REVISAR ? "Revisar" : "Info");
}
const char *smg_verdict_json_str(smg_verdict_t v) {
    return v == SMG_VERDICT_ROJO ? "rojo" : (v == SMG_VERDICT_REVISAR ? "revisar" : "limpio");
}
const char *smg_verdict_debug_str(smg_verdict_t v) {
    return v == SMG_VERDICT_ROJO ? "Rojo" : (v == SMG_VERDICT_REVISAR ? "Revisar" : "Limpio");
}

static void add_finding(smg_finding_t **arr, size_t *cnt, smg_severity_t sev, const char *kind, char *detail_take) {
    smg_finding_t *na = realloc(*arr, (*cnt + 1) * sizeof(*na));
    if (!na) { free(detail_take); return; }
    *arr = na;
    (*arr)[(*cnt)++] = (smg_finding_t){ .severity = sev, .kind = smg_strdup(kind), .detail = detail_take };
}

void smg_scan_report_free(smg_scan_report_t *r) {
    if (!r) return;
    free(r->setup); free(r->installer); free(r->cache_key);
    free(r->inno_version); free(r->app_name); free(r->extracted_to);
    for (size_t i = 0; i < r->finding_count; i++) { free(r->findings[i].kind); free(r->findings[i].detail); }
    free(r->findings);
    for (size_t i = 0; i < r->run_count; i++) {
        free(r->run_entries[i].phase); free(r->run_entries[i].program); free(r->run_entries[i].parameters);
    }
    free(r->run_entries);
    for (size_t i = 0; i < r->registry_count; i++) {
        free(r->registry[i].root); free(r->registry[i].key); free(r->registry[i].name); free(r->registry[i].value);
    }
    free(r->registry);
    for (size_t i = 0; i < r->component_count; i++) {
        free(r->components[i].name); free(r->components[i].description);
    }
    free(r->components);
    for (size_t i = 0; i < r->embedded_count; i++) {
        free(r->embedded[i].destination); free(r->embedded[i].hashlookup);
    }
    free(r->embedded);
    smg_strvec_free(&r->code.externals);
    smg_strvec_free(&r->code.dll_imports);
    smg_strvec_free(&r->code.urls);
    smg_strvec_free(&r->code.archives);
    smg_strvec_free(&r->code.tool_archives);
    smg_strvec_free(&r->code.dll_calls);
    for (size_t i = 0; i < r->code.ini_write_count; i++) {
        free(r->code.ini_writes[i].file); free(r->code.ini_writes[i].section);
        free(r->code.ini_writes[i].key); free(r->code.ini_writes[i].value);
    }
    free(r->code.ini_writes);
    free(r->clamav.status); free(r->clamav.version); smg_strvec_free(&r->clamav.detections);
    free(r->yara.status); free(r->yara.version); smg_strvec_free(&r->yara.detections);
    smg_strvec_free(&r->blind_spots);
    memset(r, 0, sizeof(*r));
}

char *smg_scan_safe_name(size_t index, const char *destination) {
    const char *base = destination ? destination : "";
    const char *s1 = strrchr(base, '\\');
    const char *s2 = strrchr(base, '/');
    const char *sep = (s1 && s2) ? (s1 > s2 ? s1 : s2) : (s1 ? s1 : s2);
    if (sep) base = sep + 1;

    smg_buf_t clean;
    smg_buf_init(&clean);
    for (const char *p = base; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c) || c == '.' || c == '_' || c == '-') smg_buf_append_ch(&clean, (char)c);
        else smg_buf_append_ch(&clean, '_');
    }
    char *res = smg_asprintf("%03zu-%s", index, clean.len > 0 ? (const char *)clean.data : "sin-nombre");
    smg_buf_free(&clean);
    return res;
}

static const char *match_red_pattern(const char *s) {
    if (!s || !*s) return NULL;
    char *low = smg_str_lower_dup(s);
    if (!low) return NULL;
    const char *hit = NULL;
    for (size_t i = 0; i < sizeof(RED_PATTERNS) / sizeof(RED_PATTERNS[0]); i++) {
        const char *pat = RED_PATTERNS[i];
        const char *p = low;
        while ((p = strstr(p, pat)) != NULL) {
            if (p == low || (!isalnum((unsigned char)p[-1]) && p[-1] != '_')) {
                hit = pat;
                break;
            }
            p++;
        }
        if (hit) break;
    }
    free(low);
    return hit;
}

static bool match_red_key(const char *key) {
    if (!key) return false;
    char *low = smg_str_lower_dup(key);
    if (!low) return false;
    bool hit = false;
    for (size_t i = 0; i < sizeof(RED_KEYS) / sizeof(RED_KEYS[0]); i++) {
        if (strstr(low, RED_KEYS[i])) { hit = true; break; }
    }
    free(low);
    return hit;
}

static char *extract_url_host(const char *url) {
    const char *rest = NULL;
    if (smg_str_starts_ci(url, "http://")) rest = url + 7;
    else if (smg_str_starts_ci(url, "https://")) rest = url + 8;
    else return NULL;
    const char *end = rest;
    while (*end && *end != '/' && *end != ':' && *end != '?') end++;
    if (end == rest) return NULL;
    char *raw = smg_strndup(rest, (size_t)(end - rest));
    char *low = smg_str_lower_dup(raw);
    free(raw);
    return low;
}

static bool is_known_host(const char *host) {
    if (!host || !*host) return true;
    for (size_t i = 0; i < sizeof(KNOWN_HOSTS) / sizeof(KNOWN_HOSTS[0]); i++) {
        const char *kh = KNOWN_HOSTS[i];
        if (strcmp(host, kh) == 0) return true;
        size_t lh = strlen(host), lk = strlen(kh);
        if (lh > lk + 1 && host[lh - lk - 1] == '.' && strcmp(host + lh - lk, kh) == 0) return true;
    }
    return false;
}

static char *tool_first_line(const char *tool, const char *arg) {
    const char *argv[] = { tool, arg, NULL };
    smg_proc_result_t r;
    smg_proc_run(argv, 10000, true, false, &r);
    char *line = NULL;
    if (!r.spawn_failed && !r.timed_out && r.exit_code == 0 && r.stdout_buf.len > 0) {
        const char *s = (const char *)r.stdout_buf.data;
        const char *nl = strchr(s, '\n');
        char *raw = nl ? smg_strndup(s, (size_t)(nl - s)) : smg_strdup(s);
        line = smg_str_trim_dup(raw);
        free(raw);
    }
    smg_proc_result_free(&r);
    return line;
}

char *smg_scan_cache_key(void) {
    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) { smg_err_free(&err); root = smg_strdup(""); }

    char *tag = NULL;
    char *rjson = smg_path_join(root, "yara/rules.json");
    yyjson_doc *doc = NULL;
    err = smg_json_read_file(rjson, &doc);
    free(rjson);
    if (smg_is_ok(err)) {
        const char *t = smg_json_get_str(yyjson_doc_get_root(doc), "tag");
        if (t) tag = smg_strdup(t);
        yyjson_doc_free(doc);
    } else {
        smg_err_free(&err);
    }
    free(root);

    char *clam = tool_first_line("clamscan", "--version");
    char *yara = tool_first_line("yara", "--version");
    char *key = smg_asprintf("smg %s | recipe 2 | %s | yara %s %s",
                             SMG_VERSION,
                             clam ? clam : "sin clamav",
                             yara ? yara : "sin yara",
                             tag ? tag : "sin reglas");
    free(clam); free(yara); free(tag);
    return key;
}

static bool csv_has_token(const char *csv, const char *tok) {
    if (!csv) return false;
    const char *p = csv;
    while (*p) {
        const char *c = strchr(p, ',');
        char *part = c ? smg_strndup(p, (size_t)(c - p)) : smg_strdup(p);
        char *tr = smg_str_trim_dup(part);
        free(part);
        bool eq = tr && strcmp(tr, tok) == 0;
        free(tr);
        if (eq) return true;
        if (!c) break;
        p = c + 1;
    }
    return false;
}

void smg_scan_analyse_components(const smg_inno_t *inno, smg_comp_info_t **out_arr, size_t *out_cnt) {
    *out_arr = NULL;
    *out_cnt = 0;
    for (size_t i = 0; i < inno->component_count; i++) {
        const smg_inno_comp_entry_t *c = &inno->components[i];
        if (!c->name || !*c->name) continue;
        bool found = false;
        for (size_t j = 0; j < *out_cnt; j++) {
            if (strcmp((*out_arr)[j].name, c->name) == 0) {
                if (csv_has_token(c->languages, "en")) {
                    free((*out_arr)[j].description);
                    (*out_arr)[j].description = smg_strdup(c->description ? c->description : "");
                }
                found = true;
                break;
            }
        }
        if (found) continue;

        char *comb = smg_asprintf("%s %s", c->name, c->description ? c->description : "");
        char *low = smg_str_lower_dup(comb);
        free(comb);
        bool redist = false;
        for (size_t h = 0; h < sizeof(REDIST_HINTS) / sizeof(REDIST_HINTS[0]); h++) {
            if (low && strstr(low, REDIST_HINTS[h])) { redist = true; break; }
        }
        free(low);

        smg_comp_info_t *na = realloc(*out_arr, (*out_cnt + 1) * sizeof(*na));
        if (!na) continue;
        *out_arr = na;
        (*out_arr)[(*out_cnt)++] = (smg_comp_info_t){
            .name = smg_strdup(c->name),
            .description = smg_strdup(c->description ? c->description : ""),
            .is_default = csv_has_token(c->types, "full"),
            .fixed = (c->flags & 1u) != 0,
            .redist = redist,
        };
    }
}

/* Streaming extraction callback for `scan` (4 GiB cap + SHA-NI on the fly!) */
typedef struct {
    const char      *files_dir;
    smg_scan_report_t *rep;
    uint64_t         total_extracted;
    size_t           pe_count;
    bool             cap_hit;

    int              cur_fd;
    char            *cur_path;
    smg_sha256_t     cur_sha;
    uint64_t         cur_size;
    uint8_t          head2[2];
    size_t           head_got;
} scan_ext_t;

static bool scan_on_begin(size_t idx, const smg_inno_file_t *f, uint64_t sz, void *u, smg_err_t *err) {
    (void)err;
    scan_ext_t *st = u;
    if (st->cap_hit) return false;
    if (st->total_extracted + sz > (4ULL << 30)) {
        st->cap_hit = true;
        add_finding(&st->rep->findings, &st->rep->finding_count, SMG_SEV_REVISAR, "extracción",
                    smg_strdup("más de 4 GiB embebidos; se detiene la extracción"));
        return false;
    }
    char *sname = smg_scan_safe_name(idx, f->destination);
    st->cur_path = smg_path_join(st->files_dir, sname);
    free(sname);
    st->cur_fd = open(st->cur_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (st->cur_fd < 0) {
        free(st->cur_path); st->cur_path = NULL;
        return false;
    }
    smg_sha256_init(&st->cur_sha);
    st->cur_size = 0;
    st->head_got = 0;
    return true;
}

static bool scan_on_chunk(const uint8_t *data, size_t len, void *u, smg_err_t *err) {
    scan_ext_t *st = u;
    if (st->head_got < 2) {
        size_t take = 2 - st->head_got;
        if (take > len) take = len;
        memcpy(st->head2 + st->head_got, data, take);
        st->head_got += take;
    }
    smg_sha256_update(&st->cur_sha, data, len);
    st->cur_size += len;
    st->total_extracted += len;
    smg_err_t werr = smg_write_all_fd(st->cur_fd, data, len);
    if (!smg_is_ok(werr)) { *err = werr; return false; }
    return true;
}

static bool scan_on_end(size_t idx, const smg_inno_file_t *f, void *u, smg_err_t *err) {
    (void)idx; (void)err;
    scan_ext_t *st = u;
    if (st->cur_fd >= 0) { close(st->cur_fd); st->cur_fd = -1; }
    free(st->cur_path); st->cur_path = NULL;

    uint8_t dig[32];
    smg_sha256_final(&st->cur_sha, dig);
    bool is_pe = (st->head_got == 2 && st->head2[0] == 'M' && st->head2[1] == 'Z');
    if (is_pe) st->pe_count++;

    smg_embedded_t *ne = realloc(st->rep->embedded, (st->rep->embedded_count + 1) * sizeof(*ne));
    if (ne) {
        st->rep->embedded = ne;
        smg_embedded_t *e = &st->rep->embedded[st->rep->embedded_count++];
        memset(e, 0, sizeof(*e));
        e->destination = smg_strdup(f->destination ? f->destination : "");
        e->size = st->cur_size;
        smg_sha256_hex(dig, e->sha256);
        e->pe = is_pe;
    }
    return true;
}

static void analyse_scripts_dir(const char *files_dir, smg_finding_t **findings, size_t *fcnt) {
    DIR *d = opendir(files_dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        const char *dot = strrchr(de->d_name, '.');
        if (!dot) continue;
        char *ext = smg_str_lower_dup(dot + 1);
        bool is_txt = false;
        for (size_t i = 0; i < sizeof(TEXT_EXTENSIONS) / sizeof(TEXT_EXTENSIONS[0]); i++) {
            if (ext && strcmp(ext, TEXT_EXTENSIONS[i]) == 0) { is_txt = true; break; }
        }
        free(ext);
        if (!is_txt) continue;

        char *fp = smg_path_join(files_dir, de->d_name);
        smg_buf_t b;
        smg_err_t err = smg_read_file_cap(fp, 2ULL << 20, &b);
        free(fp);
        if (!smg_is_ok(err)) { smg_err_free(&err); continue; }

        const char *txt = (const char *)b.data;
        const char *rp = match_red_pattern(txt);
        if (rp) {
            add_finding(findings, fcnt, SMG_SEV_ROJO, "script",
                        smg_asprintf("%s usa %s", de->d_name, rp));
        }
        char *low = smg_str_lower_dup(txt);
        if (low && (strstr(low, "hosts.exe") || strstr(low, "drivers\\etc\\hosts"))) {
            size_t hlines = 0;
            const char *p = low;
            while (*p) {
                const char *nl = strchr(p, '\n');
                size_t ll = nl ? (size_t)(nl - p) : strlen(p);
                char *ln = smg_strndup(p, ll);
                if (ln && strstr(ln, "hosts")) hlines++;
                free(ln);
                if (!nl) break;
                p = nl + 1;
            }
            add_finding(findings, fcnt, SMG_SEV_REVISAR, "script",
                        smg_asprintf("%s modifica el archivo hosts de Windows (%zu líneas); dentro de la caja solo afecta al prefix, y smg corta la postinstalación antes de llegar ahí",
                                     de->d_name, hlines));
        }
        free(low);

        /* Scan whitespace tokens for unknown URLs */
        smg_strvec_t unk_hosts;
        smg_strvec_init(&unk_hosts);
        const char *p = txt;
        while (*p) {
            while (*p && isspace((unsigned char)*p)) p++;
            if (!*p) break;
            const char *start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            const char *s = start, *e = p;
            while (s < e && (*s == '"' || *s == '\'' || *s == '(' || *s == ')')) s++;
            while (e > s && (e[-1] == '"' || e[-1] == '\'' || e[-1] == '(' || e[-1] == ')')) e--;
            if (e > s + 8) {
                char *tok = smg_strndup(s, (size_t)(e - s));
                char *host = extract_url_host(tok);
                free(tok);
                if (host && !is_known_host(host) && !smg_strvec_contains(&unk_hosts, host)) {
                    smg_strvec_push_take(&unk_hosts, host);
                } else {
                    free(host);
                }
            }
        }
        for (size_t i = 0; i < unk_hosts.len; i++) {
            add_finding(findings, fcnt, SMG_SEV_REVISAR, "script",
                        smg_asprintf("%s referencia un dominio no reconocido: %s", de->d_name, unk_hosts.items[i]));
        }
        smg_strvec_free(&unk_hosts);
        smg_buf_free(&b);
    }
    closedir(d);
}

static void run_clamav_scan(const char *const *targets, size_t ntargets,
                            smg_engine_t *out, smg_finding_t **findings, size_t *fcnt) {
    memset(out, 0, sizeof(*out));
    smg_strvec_init(&out->detections);
    out->version = tool_first_line("clamscan", "--version");
    if (!out->version) {
        out->status = smg_strdup("tool_missing");
        add_finding(findings, fcnt, SMG_SEV_REVISAR, "clamav",
                    smg_strdup("clamscan no está instalado; instala clamav y ejecuta freshclam"));
        return;
    }

    smg_strvec_t args;
    smg_strvec_init(&args);
    smg_strvec_push_dup(&args, "clamscan");
    smg_strvec_push_dup(&args, "--no-summary");
    smg_strvec_push_dup(&args, "--infected");
    smg_strvec_push_dup(&args, "--recursive");
    smg_strvec_push_dup(&args, "--stdout");
    smg_strvec_push_dup(&args, "--max-filesize=2000M");
    smg_strvec_push_dup(&args, "--max-scansize=4000M");
    for (size_t i = 0; i < ntargets; i++) smg_strvec_push_dup(&args, targets[i]);

    const char **ptrs = calloc(args.len + 1, sizeof(char *));
    for (size_t i = 0; i < args.len; i++) ptrs[i] = args.items[i];
    smg_proc_result_t r;
    smg_proc_run(ptrs, 900000, true, false, &r);
    free(ptrs);
    smg_strvec_free(&args);

    if (r.spawn_failed || r.timed_out) {
        out->status = smg_strdup("timeout_or_error");
        add_finding(findings, fcnt, SMG_SEV_REVISAR, "clamav",
                    smg_asprintf("clamscan no terminó: %s", r.timed_out ? "timeout" : strerror(r.spawn_errno)));
        smg_proc_result_free(&r);
        return;
    }

    if (r.stdout_buf.len > 0) {
        const char *p = (const char *)r.stdout_buf.data;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char *ln = smg_strndup(p, len);
            char *tr = smg_str_trim_dup(ln);
            free(ln);
            if (tr && smg_str_ends(tr, " FOUND")) {
                smg_strvec_push_dup(&out->detections, tr);
                add_finding(findings, fcnt, SMG_SEV_ROJO, "clamav", smg_strdup(tr));
            }
            free(tr);
            if (!nl) break;
            p = nl + 1;
        }
    }

    if (r.exit_code == 0 || r.exit_code == 1) {
        out->status = smg_strdup("ok");
    } else {
        out->status = smg_strdup("error");
        add_finding(findings, fcnt, SMG_SEV_REVISAR, "clamav",
                    smg_strdup("clamscan falló (¿firmas ausentes? ejecuta freshclam)"));
    }
    smg_proc_result_free(&r);
}

static void run_yara_scan(const char *const *targets, size_t ntargets,
                          smg_engine_t *out, smg_finding_t **findings, size_t *fcnt) {
    memset(out, 0, sizeof(*out));
    smg_strvec_init(&out->detections);
    char *yver = tool_first_line("yara", "--version");
    if (!yver) {
        out->status = smg_strdup("tool_missing");
        add_finding(findings, fcnt, SMG_SEV_REVISAR, "yara", smg_strdup("yara no está instalado"));
        return;
    }

    char *root = NULL;
    smg_err_t rerr = smg_data_root(&root);
    if (!smg_is_ok(rerr)) { smg_err_free(&rerr); root = smg_strdup(""); }
    char *yarc = smg_path_join(root, "yara/yara-forge-rules-core.yarc");
    char *rjson = smg_path_join(root, "yara/rules.json");
    free(root);

    char *tag = NULL;
    yyjson_doc *doc = NULL;
    rerr = smg_json_read_file(rjson, &doc);
    free(rjson);
    if (smg_is_ok(rerr)) {
        const char *t = smg_json_get_str(yyjson_doc_get_root(doc), "tag");
        if (t) tag = smg_strdup(t);
        yyjson_doc_free(doc);
    } else {
        smg_err_free(&rerr);
    }

    out->version = smg_asprintf("yara %s, reglas %s", yver, tag ? tag : "?");
    free(yver);
    free(tag);

    if (!smg_path_is_file(yarc)) {
        free(yarc);
        out->status = smg_strdup("tool_missing");
        add_finding(findings, fcnt, SMG_SEV_REVISAR, "yara",
                    smg_strdup("faltan reglas YARA; ejecuta 'smg rules update'"));
        return;
    }

    bool any_err = false;
    for (size_t i = 0; i < ntargets; i++) {
        smg_resources_t yres = smg_resources_detect();
        char ythr[24];
        snprintf(ythr, sizeof(ythr), "%zu", yres.cpus > 0 ? yres.cpus : 1);
        const char *argv[] = { "yara", "-C", "-r", "-w", "-p", ythr, yarc, targets[i], NULL };
        smg_proc_result_t r;
        smg_proc_run(argv, 900000, true, false, &r);
        if (r.spawn_failed || r.timed_out || r.exit_code != 0) {
            any_err = true;
        } else if (r.stdout_buf.len > 0) {
            const char *p = (const char *)r.stdout_buf.data;
            while (*p) {
                const char *nl = strchr(p, '\n');
                size_t len = nl ? (size_t)(nl - p) : strlen(p);
                char *ln = smg_strndup(p, len);
                char *tr = smg_str_trim_dup(ln);
                free(ln);
                if (tr && *tr) {
                    smg_strvec_push_dup(&out->detections, tr);
                    const char *sp = tr;
                    while (*sp && !isspace((unsigned char)*sp)) sp++;
                    char *rule = smg_strndup(tr, (size_t)(sp - tr));
                    char *up = smg_str_upper_dup(rule);
                    free(rule);
                    bool is_red = false;
                    for (size_t k = 0; up && k < sizeof(YARA_RED_TAGS) / sizeof(YARA_RED_TAGS[0]); k++) {
                        if (strstr(up, YARA_RED_TAGS[k])) { is_red = true; break; }
                    }
                    free(up);
                    add_finding(findings, fcnt, is_red ? SMG_SEV_ROJO : SMG_SEV_REVISAR, "yara", smg_strdup(tr));
                }
                free(tr);
                if (!nl) break;
                p = nl + 1;
            }
        }
        smg_proc_result_free(&r);
    }
    free(yarc);

    if (any_err) {
        out->status = smg_strdup("error");
        add_finding(findings, fcnt, SMG_SEV_REVISAR, "yara",
                    smg_strdup("yara falló o excedió el tiempo"));
    } else {
        out->status = smg_strdup("ok");
    }
}

static bool http_get_status_body(const char *url, const char *hdr_opt, int *out_code, char **out_body) {
    *out_code = 0;
    *out_body = NULL;
    smg_strvec_t args;
    smg_strvec_init(&args);
    smg_strvec_push_dup(&args, "curl");
    smg_strvec_push_dup(&args, "-sS");
    smg_strvec_push_dup(&args, "--max-time");
    smg_strvec_push_dup(&args, "20");
    smg_strvec_push_dup(&args, "-w");
    smg_strvec_push_dup(&args, "\n%{http_code}");
    smg_strvec_push_dup(&args, "-A");
    smg_strvec_push_dup(&args, "secure-my-games");
    if (hdr_opt) {
        smg_strvec_push_dup(&args, "-H");
        smg_strvec_push_dup(&args, hdr_opt);
    }
    smg_strvec_push_dup(&args, url);

    const char **ptrs = calloc(args.len + 1, sizeof(char *));
    for (size_t i = 0; i < args.len; i++) ptrs[i] = args.items[i];
    smg_proc_result_t r;
    smg_proc_run(ptrs, 30000, true, false, &r);
    free(ptrs);
    smg_strvec_free(&args);

    bool ok = false;
    if (!r.spawn_failed && !r.timed_out && r.exit_code == 0 && r.stdout_buf.len > 0) {
        const char *s = (const char *)r.stdout_buf.data;
        const char *last_nl = strrchr(s, '\n');
        if (last_nl) {
            *out_code = atoi(last_nl + 1);
            *out_body = smg_strndup(s, (size_t)(last_nl - s));
            ok = true;
        }
    }
    smg_proc_result_free(&r);
    return ok;
}

void smg_scan_lookup_online(smg_embedded_t *items, size_t count, const char *setup_sha,
                            smg_finding_t **findings, size_t *fcnt) {
    smg_strvec_t hashes;
    smg_strvec_init(&hashes);
    if (setup_sha && *setup_sha) smg_strvec_push_dup(&hashes, setup_sha);
    for (size_t i = 0; i < count; i++) {
        if (items[i].pe && !smg_strvec_contains(&hashes, items[i].sha256)) {
            smg_strvec_push_dup(&hashes, items[i].sha256);
        }
    }

    const char *vt_key = getenv("VT_API_KEY");
    bool use_vt = vt_key && *vt_key;
    char *vt_hdr = use_vt ? smg_asprintf("x-apikey: %s", vt_key) : NULL;

    size_t checked = 0, unknown = 0;
    for (size_t i = 0; i < hashes.len; i++) {
        const char *h = hashes.items[i];
        char *url = smg_asprintf("https://hashlookup.circl.lu/lookup/sha256/%s", h);
        int code = 0;
        char *body = NULL;
        char *hl = NULL;
        if (http_get_status_body(url, NULL, &code, &body)) {
            checked++;
            if (code == 200 && body) {
                yyjson_doc *d = yyjson_read(body, strlen(body), 0);
                const char *fn = d ? smg_json_get_str(yyjson_doc_get_root(d), "FileName") : NULL;
                hl = smg_asprintf("conocido: %s", fn ? fn : "conocido");
                if (d) yyjson_doc_free(d);
            } else if (code == 404) {
                hl = smg_strdup("desconocido");
                unknown++;
            }
        }
        free(url); free(body);

        bool has_vt = false;
        uint64_t vt_mal = 0;
        if (use_vt) {
            char *vurl = smg_asprintf("https://www.virustotal.com/api/v3/files/%s", h);
            int vcode = 0;
            char *vbody = NULL;
            if (http_get_status_body(vurl, vt_hdr, &vcode, &vbody) && vcode == 200 && vbody) {
                yyjson_doc *d = yyjson_read(vbody, strlen(vbody), 0);
                if (d) {
                    yyjson_val *data = yyjson_obj_get(yyjson_doc_get_root(d), "data");
                    yyjson_val *attr = data ? yyjson_obj_get(data, "attributes") : NULL;
                    yyjson_val *stats = attr ? yyjson_obj_get(attr, "last_analysis_stats") : NULL;
                    yyjson_val *mal = stats ? yyjson_obj_get(stats, "malicious") : NULL;
                    if (mal && yyjson_is_uint(mal)) {
                        has_vt = true;
                        vt_mal = yyjson_get_uint(mal);
                        if (vt_mal >= 10) {
                            add_finding(findings, fcnt, SMG_SEV_ROJO, "virustotal",
                                        smg_asprintf("%s: %llu motores lo marcan como malicioso", h, (unsigned long long)vt_mal));
                        } else if (vt_mal >= 3) {
                            add_finding(findings, fcnt, SMG_SEV_REVISAR, "virustotal",
                                        smg_asprintf("%s: %llu motores lo marcan como malicioso", h, (unsigned long long)vt_mal));
                        }
                    }
                    yyjson_doc_free(d);
                }
            }
            free(vurl); free(vbody);
        }

        for (size_t j = 0; j < count; j++) {
            if (strcmp(items[j].sha256, h) == 0) {
                free(items[j].hashlookup);
                items[j].hashlookup = hl;
                hl = NULL;
                if (has_vt) { items[j].has_vt = true; items[j].vt_malicious = vt_mal; }
                break;
            }
        }
        free(hl);
    }

    add_finding(findings, fcnt, SMG_SEV_INFO, "hashlookup",
                smg_asprintf("CIRCL hashlookup: %zu hashes consultados, %zu desconocidos (desconocido no implica malicioso)%s",
                             checked, unknown, use_vt ? "" : "; VirusTotal omitido (sin VT_API_KEY)"));
    free(vt_hdr);
    smg_strvec_free(&hashes);
}

static smg_verdict_t compute_verdict(const smg_finding_t *findings, size_t cnt) {
    smg_verdict_t v = SMG_VERDICT_LIMPIO;
    for (size_t i = 0; i < cnt; i++) {
        if (findings[i].severity == SMG_SEV_ROJO) return SMG_VERDICT_ROJO;
        if (findings[i].severity == SMG_SEV_REVISAR) v = SMG_VERDICT_REVISAR;
    }
    return v;
}

smg_err_t smg_scan_collect_in(const char *setup_path, bool online, const char *extract_root_opt, smg_scan_report_t *out) {
    memset(out, 0, sizeof(*out));
    char *canon = smg_canonicalize(setup_path);
    if (!canon) return smg_err_io("resolver instalador", setup_path, errno);

    smg_err_t err = smg_sha256_file(canon, out->setup_sha256);
    if (!smg_is_ok(err)) { free(canon); return err; }

    out->setup = canon;
    out->online = online;
    out->cache_key = smg_scan_cache_key();

    /* Determine extraction directory */
    char *files_dir = NULL;
    if (extract_root_opt) {
        files_dir = smg_path_join(extract_root_opt, "files");
    } else {
        char *root = NULL;
        err = smg_data_root(&root);
        if (!smg_is_ok(err)) { smg_scan_report_free(out); return err; }
        files_dir = smg_asprintf("%s/scans/%s/files", root, out->setup_sha256);
        free(root);
    }
    err = smg_mkdir_p(files_dir, 0755);
    if (!smg_is_ok(err)) { free(files_dir); smg_scan_report_free(out); return err; }
    out->extracted_to = files_dir;

    /* Try parsing as Inno Setup */
    smg_inno_t inno;
    smg_err_t ierr = smg_inno_open(canon, &inno);
    if (!smg_is_ok(ierr)) {
        out->installer = smg_strdup("unknown");
        add_finding(&out->findings, &out->finding_count, SMG_SEV_REVISAR, "instalador",
                    smg_asprintf("no es un Inno Setup legible (%s); no se puede ver qué ejecutará", ierr.msg ? ierr.msg : ""));
        smg_err_free(&ierr);
    } else {
        out->installer = smg_strdup("inno");
        out->inno_version = smg_strdup(inno.version_str);
        if (inno.app_name && *inno.app_name) out->app_name = smg_strdup(inno.app_name);

        smg_scan_analyse_components(&inno, &out->components, &out->component_count);

        /* [Run] & [UninstallRun] */
        smg_strvec_t seen_runs;
        smg_strvec_init(&seen_runs);
        for (int pass = 0; pass < 2; pass++) {
            const char *phase = (pass == 0) ? "install" : "uninstall";
            const smg_inno_run_t *arr = (pass == 0) ? inno.run_entries : inno.uninstall_run_entries;
            size_t cnt = (pass == 0) ? inno.run_count : inno.uninstall_run_count;
            for (size_t i = 0; i < cnt; i++) {
                const char *prog = arr[i].name ? arr[i].name : "";
                const char *params = arr[i].parameters ? arr[i].parameters : "";
                smg_run_info_t *nr = realloc(out->run_entries, (out->run_count + 1) * sizeof(*nr));
                if (nr) {
                    out->run_entries = nr;
                    out->run_entries[out->run_count++] = (smg_run_info_t){
                        .phase = smg_strdup(phase),
                        .program = smg_strdup(prog),
                        .parameters = smg_strdup(params),
                        .postinstall = (arr[i].flags & SMG_INNO_RUN_POST_INSTALL) != 0,
                        .unchecked = (arr[i].flags & SMG_INNO_RUN_UNCHECKED) != 0,
                        .skip_if_silent = (arr[i].flags & SMG_INNO_RUN_SKIP_IF_SILENT) != 0,
                        .shell_execute = (arr[i].flags & SMG_INNO_RUN_SHELL_EXECUTE) != 0,
                    };
                }
                char *dedup_k = smg_asprintf("%s\x01%s\x01%s", phase, prog, params);
                if (!smg_strvec_contains(&seen_runs, dedup_k)) {
                    smg_strvec_push_take(&seen_runs, dedup_k);
                    char *cmd = (*params) ? smg_asprintf("%s %s", prog, params) : smg_strdup(prog);
                    const char *rp = match_red_pattern(cmd);
                    if (rp) {
                        add_finding(&out->findings, &out->finding_count, SMG_SEV_ROJO, "run",
                                    smg_asprintf("%s: '%s' usa %s", phase, cmd, rp));
                    } else if (smg_str_starts_ci(prog, "http://") || smg_str_starts_ci(prog, "https://")) {
                        add_finding(&out->findings, &out->finding_count, SMG_SEV_INFO, "run",
                                    smg_asprintf("%s: abre la web %s", phase, prog));
                    } else {
                        const char *dot = strrchr(prog, '.');
                        bool is_scr = false;
                        if (dot) {
                            char *el = smg_str_lower_dup(dot + 1);
                            for (size_t k = 0; el && k < sizeof(TEXT_EXTENSIONS) / sizeof(TEXT_EXTENSIONS[0]); k++) {
                                if (strcmp(el, TEXT_EXTENSIONS[k]) == 0) { is_scr = true; break; }
                            }
                            free(el);
                        }
                        if (is_scr) {
                            add_finding(&out->findings, &out->finding_count, SMG_SEV_INFO, "run",
                                        smg_asprintf("%s: ejecuta un script: '%s' (se analiza su contenido)", phase, cmd));
                        } else {
                            add_finding(&out->findings, &out->finding_count, SMG_SEV_INFO, "run",
                                        smg_asprintf("%s: ejecuta '%s'", phase, cmd));
                        }
                    }
                    free(cmd);
                } else {
                    free(dedup_k);
                }
            }
        }
        smg_strvec_free(&seen_runs);

        /* [Registry] */
        for (size_t i = 0; i < inno.registry_count; i++) {
            const smg_inno_reg_t *rg = &inno.registry[i];
            const char *key = rg->key ? rg->key : "";
            const char *name = rg->name ? rg->name : "";
            const char *val = rg->value ? rg->value : "";
            smg_reg_info_t *nr = realloc(out->registry, (out->registry_count + 1) * sizeof(*nr));
            if (nr) {
                out->registry = nr;
                out->registry[out->registry_count++] = (smg_reg_info_t){
                    .root = smg_strdup(rg->root ? rg->root : "Unset"),
                    .key = smg_strdup(key),
                    .name = smg_strdup(name),
                    .value = smg_strdup(val),
                };
            }
            bool bad = match_red_key(key) || match_red_pattern(val) != NULL;
            add_finding(&out->findings, &out->finding_count, bad ? SMG_SEV_ROJO : SMG_SEV_INFO, "registro",
                        smg_asprintf("%s\\%s %s = %s%s", rg->root ? rg->root : "Unset", key, name, val,
                                     bad ? " (persistencia o defensas)" : ""));
        }

        /* [Code] PascalScript IFPS */
        if (inno.compiled_code_len > 0) {
            smg_ps_analysis_t ps;
            smg_err_t perr = smg_ps_analyse(inno.compiled_code, inno.compiled_code_len, &ps);
            if (!smg_is_ok(perr)) {
                add_finding(&out->findings, &out->finding_count, SMG_SEV_REVISAR, "code",
                            smg_asprintf("[Code] presente pero no se pudo desensamblar: %s", perr.msg ? perr.msg : ""));
                smg_err_free(&perr);
            } else {
                out->code.present = true;
                out->code.instructions = ps.instructions;
                out->code.externals = ps.externals; ps.externals = (smg_strvec_t){0};
                out->code.dll_imports = ps.dll_imports; ps.dll_imports = (smg_strvec_t){0};
                out->code.dll_calls = ps.dll_calls; ps.dll_calls = (smg_strvec_t){0};
                out->code.archives = ps.archives; ps.archives = (smg_strvec_t){0};
                out->code.tool_archives = ps.tool_archives; ps.tool_archives = (smg_strvec_t){0};
                out->code.ini_writes = ps.ini_writes; out->code.ini_write_count = ps.ini_write_count;
                ps.ini_writes = NULL; ps.ini_write_count = 0;

                smg_strvec_t unk_hosts;
                smg_strvec_init(&unk_hosts);
                for (size_t i = 0; i < ps.literals.len; i++) {
                    const char *lit = ps.literals.items[i];
                    char *host = extract_url_host(lit);
                    if (host) {
                        if (!smg_strvec_contains(&out->code.urls, lit)) smg_strvec_push_dup(&out->code.urls, lit);
                        if (!is_known_host(host) && !smg_strvec_contains(&unk_hosts, host)) {
                            smg_strvec_push_dup(&unk_hosts, host);
                        }
                        free(host);
                    }
                    const char *rp = match_red_pattern(lit);
                    if (rp) {
                        char *trunc = smg_strndup(lit, 160);
                        add_finding(&out->findings, &out->finding_count, SMG_SEV_ROJO, "code",
                                    smg_asprintf("[Code] contiene '%s' (%s)", trunc, rp));
                        free(trunc);
                    }
                }
                for (size_t i = 0; i < unk_hosts.len; i++) {
                    add_finding(&out->findings, &out->finding_count, SMG_SEV_REVISAR, "code",
                                smg_asprintf("[Code] referencia un dominio no reconocido: %s", unk_hosts.items[i]));
                }
                smg_strvec_free(&unk_hosts);

                smg_buf_t effects;
                smg_buf_init(&effects);
                for (size_t i = 0; i < out->code.externals.len; i++) {
                    for (size_t k = 0; k < sizeof(DANGEROUS_EXTERNALS) / sizeof(DANGEROUS_EXTERNALS[0]); k++) {
                        if (strcmp(out->code.externals.items[i], DANGEROUS_EXTERNALS[k]) == 0) {
                            if (effects.len > 0) smg_buf_append_str(&effects, ", ");
                            smg_buf_append_str(&effects, out->code.externals.items[i]);
                            break;
                        }
                    }
                }
                add_finding(&out->findings, &out->finding_count, SMG_SEV_INFO, "code",
                            smg_asprintf("[Code]: %zu funciones del host, %zu importaciones DLL, %zu URLs; llamadas con efectos: %s",
                                         out->code.externals.len, out->code.dll_imports.len, out->code.urls.len,
                                         effects.len > 0 ? (const char *)effects.data : "ninguna"));
                smg_buf_free(&effects);

                smg_buf_t sysdlls;
                smg_buf_init(&sysdlls);
                for (size_t i = 0; i < out->code.dll_imports.len; i++) {
                    for (size_t k = 0; k < sizeof(SYS_DLL_PREFIXES) / sizeof(SYS_DLL_PREFIXES[0]); k++) {
                        if (smg_str_starts_ci(out->code.dll_imports.items[i], SYS_DLL_PREFIXES[k])) {
                            if (sysdlls.len > 0) smg_buf_append_str(&sysdlls, ", ");
                            smg_buf_append_str(&sysdlls, out->code.dll_imports.items[i]);
                            break;
                        }
                    }
                }
                if (sysdlls.len > 0) {
                    add_finding(&out->findings, &out->finding_count, SMG_SEV_REVISAR, "code",
                                smg_asprintf("[Code] llama a APIs de red/registro/sistema: %s", (const char *)sysdlls.data));
                }
                smg_buf_free(&sysdlls);
                smg_ps_analysis_free(&ps);
            }
        }

        /* Streaming extraction of embedded Inno files */
        scan_ext_t ext = { .files_dir = files_dir, .rep = out, .cur_fd = -1 };
        smg_err_t xerr = smg_inno_extract_all(&inno, scan_on_begin, scan_on_chunk, scan_on_end, &ext);
        if (ext.cur_fd >= 0) close(ext.cur_fd);
        free(ext.cur_path);
        if (!smg_is_ok(xerr)) {
            add_finding(&out->findings, &out->finding_count, SMG_SEV_REVISAR, "extracción",
                        smg_asprintf("un archivo embebido no se pudo extraer: %s", xerr.msg ? xerr.msg : ""));
            smg_err_free(&xerr);
        }
        add_finding(&out->findings, &out->finding_count, SMG_SEV_INFO, "extracción",
                    smg_asprintf("%zu archivos embebidos extraídos sin ejecutar (%zu PE)",
                                 out->embedded_count, ext.pe_count));

        smg_inno_free(&inno);
    }

    analyse_scripts_dir(files_dir, &out->findings, &out->finding_count);

    const char *scan_targets[2] = { canon, files_dir };
    run_clamav_scan(scan_targets, 2, &out->clamav, &out->findings, &out->finding_count);
    run_yara_scan(scan_targets, 2, &out->yara, &out->findings, &out->finding_count);

    if (online) {
        smg_scan_lookup_online(out->embedded, out->embedded_count, out->setup_sha256,
                               &out->findings, &out->finding_count);
    }

    smg_strvec_push_dup(&out->blind_spots, "El contenido comprimido dentro de los .bin externos (FreeArc/SREP/LOLZ) solo se audita tras instalar con 'smg audit'.");
    smg_strvec_push_dup(&out->blind_spots, "Las firmas antivirus y YARA detectan amenazas conocidas; el aislamiento de la caja (sin red, sin HOME) sigue siendo la barrera principal.");

    out->verdict = compute_verdict(out->findings, out->finding_count);
    return SMG_OK;
}

yyjson_mut_doc *smg_scan_report_to_json(const smg_scan_report_t *r) {
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *o = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, o);

    yyjson_mut_obj_add_uint(doc, o, "schema_version", 1);
    yyjson_mut_obj_add_str(doc, o, "setup", r->setup ? r->setup : "");
    yyjson_mut_obj_add_str(doc, o, "setup_sha256", r->setup_sha256);
    yyjson_mut_obj_add_str(doc, o, "installer", r->installer ? r->installer : "unknown");
    yyjson_mut_obj_add_str(doc, o, "cache_key", r->cache_key ? r->cache_key : "");
    if (r->inno_version) yyjson_mut_obj_add_str(doc, o, "inno_version", r->inno_version);
    else yyjson_mut_obj_add_null(doc, o, "inno_version");
    if (r->app_name) yyjson_mut_obj_add_str(doc, o, "app_name", r->app_name);
    else yyjson_mut_obj_add_null(doc, o, "app_name");
    yyjson_mut_obj_add_str(doc, o, "verdict", smg_verdict_json_str(r->verdict));

    yyjson_mut_val *farr = yyjson_mut_arr(doc);
    for (size_t i = 0; i < r->finding_count; i++) {
        yyjson_mut_val *fo = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_str(doc, fo, "severity", smg_severity_json_str(r->findings[i].severity));
        yyjson_mut_obj_add_str(doc, fo, "kind", r->findings[i].kind);
        yyjson_mut_obj_add_str(doc, fo, "detail", r->findings[i].detail);
        yyjson_mut_arr_append(farr, fo);
    }
    yyjson_mut_obj_add_val(doc, o, "findings", farr);

    yyjson_mut_val *rarr = yyjson_mut_arr(doc);
    for (size_t i = 0; i < r->run_count; i++) {
        yyjson_mut_val *ro = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_str(doc, ro, "phase", r->run_entries[i].phase);
        yyjson_mut_obj_add_str(doc, ro, "program", r->run_entries[i].program);
        yyjson_mut_obj_add_str(doc, ro, "parameters", r->run_entries[i].parameters);
        yyjson_mut_obj_add_bool(doc, ro, "postinstall", r->run_entries[i].postinstall);
        yyjson_mut_obj_add_bool(doc, ro, "unchecked", r->run_entries[i].unchecked);
        yyjson_mut_obj_add_bool(doc, ro, "skip_if_silent", r->run_entries[i].skip_if_silent);
        yyjson_mut_obj_add_bool(doc, ro, "shell_execute", r->run_entries[i].shell_execute);
        yyjson_mut_arr_append(rarr, ro);
    }
    yyjson_mut_obj_add_val(doc, o, "run_entries", rarr);

    yyjson_mut_val *regarr = yyjson_mut_arr(doc);
    for (size_t i = 0; i < r->registry_count; i++) {
        yyjson_mut_val *ro = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_str(doc, ro, "root", r->registry[i].root);
        yyjson_mut_obj_add_str(doc, ro, "key", r->registry[i].key);
        yyjson_mut_obj_add_str(doc, ro, "name", r->registry[i].name);
        yyjson_mut_obj_add_str(doc, ro, "value", r->registry[i].value);
        yyjson_mut_arr_append(regarr, ro);
    }
    yyjson_mut_obj_add_val(doc, o, "registry", regarr);

    yyjson_mut_val *carr = yyjson_mut_arr(doc);
    for (size_t i = 0; i < r->component_count; i++) {
        yyjson_mut_val *co = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_str(doc, co, "name", r->components[i].name);
        yyjson_mut_obj_add_str(doc, co, "description", r->components[i].description);
        yyjson_mut_obj_add_bool(doc, co, "default", r->components[i].is_default);
        yyjson_mut_obj_add_bool(doc, co, "fixed", r->components[i].fixed);
        yyjson_mut_obj_add_bool(doc, co, "redist", r->components[i].redist);
        yyjson_mut_arr_append(carr, co);
    }
    yyjson_mut_obj_add_val(doc, o, "components", carr);

    yyjson_mut_val *earr = yyjson_mut_arr(doc);
    for (size_t i = 0; i < r->embedded_count; i++) {
        yyjson_mut_val *eo = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_str(doc, eo, "destination", r->embedded[i].destination);
        yyjson_mut_obj_add_uint(doc, eo, "size", r->embedded[i].size);
        yyjson_mut_obj_add_str(doc, eo, "sha256", r->embedded[i].sha256);
        yyjson_mut_obj_add_bool(doc, eo, "pe", r->embedded[i].pe);
        if (r->embedded[i].hashlookup) yyjson_mut_obj_add_str(doc, eo, "hashlookup", r->embedded[i].hashlookup);
        else yyjson_mut_obj_add_null(doc, eo, "hashlookup");
        if (r->embedded[i].has_vt) yyjson_mut_obj_add_uint(doc, eo, "virustotal_malicious", r->embedded[i].vt_malicious);
        else yyjson_mut_obj_add_null(doc, eo, "virustotal_malicious");
        yyjson_mut_arr_append(earr, eo);
    }
    yyjson_mut_obj_add_val(doc, o, "embedded", earr);

    if (r->code.present) {
        yyjson_mut_val *co = yyjson_mut_obj(doc);
        yyjson_mut_val *a1 = yyjson_mut_arr(doc), *a2 = yyjson_mut_arr(doc), *a3 = yyjson_mut_arr(doc);
        yyjson_mut_val *a4 = yyjson_mut_arr(doc), *a5 = yyjson_mut_arr(doc), *a6 = yyjson_mut_arr(doc), *a7 = yyjson_mut_arr(doc);
        for (size_t i = 0; i < r->code.externals.len; i++) yyjson_mut_arr_add_str(doc, a1, r->code.externals.items[i]);
        for (size_t i = 0; i < r->code.dll_imports.len; i++) yyjson_mut_arr_add_str(doc, a2, r->code.dll_imports.items[i]);
        for (size_t i = 0; i < r->code.urls.len; i++) yyjson_mut_arr_add_str(doc, a3, r->code.urls.items[i]);
        for (size_t i = 0; i < r->code.archives.len; i++) yyjson_mut_arr_add_str(doc, a4, r->code.archives.items[i]);
        for (size_t i = 0; i < r->code.tool_archives.len; i++) yyjson_mut_arr_add_str(doc, a5, r->code.tool_archives.items[i]);
        for (size_t i = 0; i < r->code.ini_write_count; i++) {
            yyjson_mut_val *io = yyjson_mut_obj(doc);
            yyjson_mut_obj_add_str(doc, io, "file", r->code.ini_writes[i].file);
            yyjson_mut_obj_add_str(doc, io, "section", r->code.ini_writes[i].section);
            yyjson_mut_obj_add_str(doc, io, "key", r->code.ini_writes[i].key);
            yyjson_mut_obj_add_str(doc, io, "value", r->code.ini_writes[i].value);
            yyjson_mut_arr_append(a6, io);
        }
        for (size_t i = 0; i < r->code.dll_calls.len; i++) yyjson_mut_arr_add_str(doc, a7, r->code.dll_calls.items[i]);
        yyjson_mut_obj_add_val(doc, co, "externals", a1);
        yyjson_mut_obj_add_val(doc, co, "dll_imports", a2);
        yyjson_mut_obj_add_val(doc, co, "urls", a3);
        yyjson_mut_obj_add_uint(doc, co, "instructions", (uint64_t)r->code.instructions);
        yyjson_mut_obj_add_val(doc, co, "archives", a4);
        yyjson_mut_obj_add_val(doc, co, "tool_archives", a5);
        yyjson_mut_obj_add_val(doc, co, "ini_writes", a6);
        yyjson_mut_obj_add_val(doc, co, "dll_calls", a7);
        yyjson_mut_obj_add_val(doc, o, "code", co);
    } else {
        yyjson_mut_obj_add_null(doc, o, "code");
    }

    #define ADD_ENGINE(field, eng) do { \
        yyjson_mut_val *_eo = yyjson_mut_obj(doc); \
        yyjson_mut_obj_add_str(doc, _eo, "status", (eng).status ? (eng).status : "error"); \
        if ((eng).version) yyjson_mut_obj_add_str(doc, _eo, "version", (eng).version); \
        else yyjson_mut_obj_add_null(doc, _eo, "version"); \
        yyjson_mut_val *_da = yyjson_mut_arr(doc); \
        for (size_t _i = 0; _i < (eng).detections.len; _i++) yyjson_mut_arr_add_str(doc, _da, (eng).detections.items[_i]); \
        yyjson_mut_obj_add_val(doc, _eo, "detections", _da); \
        yyjson_mut_obj_add_val(doc, o, (field), _eo); \
    } while (0)
    ADD_ENGINE("clamav", r->clamav);
    ADD_ENGINE("yara", r->yara);
    #undef ADD_ENGINE

    yyjson_mut_obj_add_bool(doc, o, "online", r->online);
    yyjson_mut_val *barr = yyjson_mut_arr(doc);
    for (size_t i = 0; i < r->blind_spots.len; i++) yyjson_mut_arr_add_str(doc, barr, r->blind_spots.items[i]);
    yyjson_mut_obj_add_val(doc, o, "blind_spots", barr);
    yyjson_mut_obj_add_str(doc, o, "extracted_to", r->extracted_to ? r->extracted_to : "");
    return doc;
}

static smg_severity_t parse_sev(const char *s) {
    if (!s) return SMG_SEV_INFO;
    if (strcmp(s, "rojo") == 0) return SMG_SEV_ROJO;
    if (strcmp(s, "revisar") == 0) return SMG_SEV_REVISAR;
    return SMG_SEV_INFO;
}

static smg_verdict_t parse_verdict(const char *s) {
    if (!s) return SMG_VERDICT_LIMPIO;
    if (strcmp(s, "rojo") == 0) return SMG_VERDICT_ROJO;
    if (strcmp(s, "revisar") == 0) return SMG_VERDICT_REVISAR;
    return SMG_VERDICT_LIMPIO;
}

static void read_str_arr(yyjson_val *obj, const char *key, smg_strvec_t *out) {
    smg_strvec_init(out);
    yyjson_val *a = yyjson_obj_get(obj, key);
    if (!a || !yyjson_is_arr(a)) return;
    size_t idx, max;
    yyjson_val *v;
    yyjson_arr_foreach(a, idx, max, v) {
        if (yyjson_is_str(v)) smg_strvec_push_dup(out, yyjson_get_str(v));
    }
}

smg_err_t smg_scan_report_from_json(yyjson_val *root, smg_scan_report_t *out) {
    memset(out, 0, sizeof(*out));
    if (!root || !yyjson_is_obj(root)) return smg_err_new(23, "informe de análisis JSON inválido");

    const char *sha = smg_json_get_str(root, "setup_sha256");
    if (!sha || strlen(sha) != 64) return smg_err_new(23, "informe sin setup_sha256 válido");
    memcpy(out->setup_sha256, sha, 65);

    out->setup        = smg_strdup(smg_json_get_str(root, "setup"));
    out->installer    = smg_strdup(smg_json_get_str(root, "installer"));
    out->cache_key    = smg_strdup(smg_json_get_str(root, "cache_key"));
    out->inno_version = smg_strdup(smg_json_get_str(root, "inno_version"));
    out->app_name     = smg_strdup(smg_json_get_str(root, "app_name"));
    out->extracted_to = smg_strdup(smg_json_get_str(root, "extracted_to"));
    out->verdict      = parse_verdict(smg_json_get_str(root, "verdict"));
    out->online       = smg_json_get_bool(root, "online", false);

    size_t idx, max;
    yyjson_val *v;

    yyjson_val *farr = yyjson_obj_get(root, "findings");
    if (farr && yyjson_is_arr(farr)) {
        yyjson_arr_foreach(farr, idx, max, v) {
            add_finding(&out->findings, &out->finding_count,
                        parse_sev(smg_json_get_str(v, "severity")),
                        smg_json_get_str(v, "kind") ? smg_json_get_str(v, "kind") : "",
                        smg_strdup(smg_json_get_str(v, "detail") ? smg_json_get_str(v, "detail") : ""));
        }
    }

    yyjson_val *rarr = yyjson_obj_get(root, "run_entries");
    if (rarr && yyjson_is_arr(rarr)) {
        yyjson_arr_foreach(rarr, idx, max, v) {
            smg_run_info_t *nr = realloc(out->run_entries, (out->run_count + 1) * sizeof(*nr));
            if (nr) {
                out->run_entries = nr;
                out->run_entries[out->run_count++] = (smg_run_info_t){
                    .phase = smg_strdup(smg_json_get_str(v, "phase") ? smg_json_get_str(v, "phase") : "install"),
                    .program = smg_strdup(smg_json_get_str(v, "program") ? smg_json_get_str(v, "program") : ""),
                    .parameters = smg_strdup(smg_json_get_str(v, "parameters") ? smg_json_get_str(v, "parameters") : ""),
                    .postinstall = smg_json_get_bool(v, "postinstall", false),
                    .unchecked = smg_json_get_bool(v, "unchecked", false),
                    .skip_if_silent = smg_json_get_bool(v, "skip_if_silent", false),
                    .shell_execute = smg_json_get_bool(v, "shell_execute", false),
                };
            }
        }
    }

    yyjson_val *carr = yyjson_obj_get(root, "components");
    if (carr && yyjson_is_arr(carr)) {
        yyjson_arr_foreach(carr, idx, max, v) {
            smg_comp_info_t *nc = realloc(out->components, (out->component_count + 1) * sizeof(*nc));
            if (nc) {
                out->components = nc;
                out->components[out->component_count++] = (smg_comp_info_t){
                    .name = smg_strdup(smg_json_get_str(v, "name") ? smg_json_get_str(v, "name") : ""),
                    .description = smg_strdup(smg_json_get_str(v, "description") ? smg_json_get_str(v, "description") : ""),
                    .is_default = smg_json_get_bool(v, "default", false),
                    .fixed = smg_json_get_bool(v, "fixed", false),
                    .redist = smg_json_get_bool(v, "redist", false),
                };
            }
        }
    }

    yyjson_val *earr = yyjson_obj_get(root, "embedded");
    if (earr && yyjson_is_arr(earr)) {
        yyjson_arr_foreach(earr, idx, max, v) {
            smg_embedded_t *ne = realloc(out->embedded, (out->embedded_count + 1) * sizeof(*ne));
            if (ne) {
                out->embedded = ne;
                smg_embedded_t *e = &out->embedded[out->embedded_count++];
                memset(e, 0, sizeof(*e));
                e->destination = smg_strdup(smg_json_get_str(v, "destination") ? smg_json_get_str(v, "destination") : "");
                e->size = smg_json_get_u64(v, "size", 0);
                const char *es = smg_json_get_str(v, "sha256");
                if (es && strlen(es) == 64) memcpy(e->sha256, es, 65);
                e->pe = smg_json_get_bool(v, "pe", false);
                const char *hl = smg_json_get_str(v, "hashlookup");
                if (hl) e->hashlookup = smg_strdup(hl);
                yyjson_val *vt = yyjson_obj_get(v, "virustotal_malicious");
                if (vt && yyjson_is_uint(vt)) { e->has_vt = true; e->vt_malicious = yyjson_get_uint(vt); }
            }
        }
    }

    yyjson_val *co = yyjson_obj_get(root, "code");
    if (co && yyjson_is_obj(co)) {
        out->code.present = true;
        out->code.instructions = (size_t)smg_json_get_u64(co, "instructions", 0);
        read_str_arr(co, "externals", &out->code.externals);
        read_str_arr(co, "dll_imports", &out->code.dll_imports);
        read_str_arr(co, "urls", &out->code.urls);
        read_str_arr(co, "archives", &out->code.archives);
        read_str_arr(co, "tool_archives", &out->code.tool_archives);
        read_str_arr(co, "dll_calls", &out->code.dll_calls);
        yyjson_val *iwa = yyjson_obj_get(co, "ini_writes");
        if (iwa && yyjson_is_arr(iwa)) {
            yyjson_arr_foreach(iwa, idx, max, v) {
                smg_ini_write_t *nw = realloc(out->code.ini_writes, (out->code.ini_write_count + 1) * sizeof(*nw));
                if (nw) {
                    out->code.ini_writes = nw;
                    out->code.ini_writes[out->code.ini_write_count++] = (smg_ini_write_t){
                        .file = smg_strdup(smg_json_get_str(v, "file") ? smg_json_get_str(v, "file") : ""),
                        .section = smg_strdup(smg_json_get_str(v, "section") ? smg_json_get_str(v, "section") : ""),
                        .key = smg_strdup(smg_json_get_str(v, "key") ? smg_json_get_str(v, "key") : ""),
                        .value = smg_strdup(smg_json_get_str(v, "value") ? smg_json_get_str(v, "value") : ""),
                    };
                }
            }
        }
    }

    yyjson_val *ce = yyjson_obj_get(root, "clamav");
    if (ce && yyjson_is_obj(ce)) {
        out->clamav.status = smg_strdup(smg_json_get_str(ce, "status"));
        out->clamav.version = smg_strdup(smg_json_get_str(ce, "version"));
        read_str_arr(ce, "detections", &out->clamav.detections);
    }
    yyjson_val *ye = yyjson_obj_get(root, "yara");
    if (ye && yyjson_is_obj(ye)) {
        out->yara.status = smg_strdup(smg_json_get_str(ye, "status"));
        out->yara.version = smg_strdup(smg_json_get_str(ye, "version"));
        read_str_arr(ye, "detections", &out->yara.detections);
    }
    read_str_arr(root, "blind_spots", &out->blind_spots);
    return SMG_OK;
}

char *smg_scan_summary(const smg_scan_report_t *r) {
    smg_buf_t b;
    smg_buf_init(&b);
    smg_buf_appendf(&b, "%s | %s %s | veredicto: %s\n",
                    r->app_name ? r->app_name : "?",
                    r->installer ? r->installer : "unknown",
                    r->inno_version ? r->inno_version : "",
                    smg_verdict_debug_str(r->verdict));
    for (size_t i = 0; i < r->finding_count; i++) {
        if (r->findings[i].severity != SMG_SEV_INFO ||
            strcmp(r->findings[i].kind, "code") == 0 ||
            strcmp(r->findings[i].kind, "extracción") == 0) {
            smg_buf_appendf(&b, "  [%s] %s: %s\n",
                            smg_severity_debug_str(r->findings[i].severity),
                            r->findings[i].kind, r->findings[i].detail);
        }
    }
    smg_buf_appendf(&b, "  ClamAV: %s (%zu detecciones) | YARA: %s (%zu coincidencias)\n",
                    r->clamav.status ? r->clamav.status : "-", r->clamav.detections.len,
                    r->yara.status ? r->yara.status : "-", r->yara.detections.len);
    smg_buf_appendf(&b, "  Extraído en: %s\n", r->extracted_to ? r->extracted_to : "");
    return smg_buf_detach_cstr(&b);
}

char *smg_scan_markdown(const smg_scan_report_t *r) {
    smg_buf_t b;
    smg_buf_init(&b);
    smg_buf_appendf(&b, "# Análisis estático: %s\n\n", r->app_name ? r->app_name : "?");
    smg_buf_appendf(&b, "- Setup: `%s`\n", r->setup ? r->setup : "");
    smg_buf_appendf(&b, "- SHA256: `%s`\n", r->setup_sha256);
    smg_buf_appendf(&b, "- Instalador: %s %s\n", r->installer ? r->installer : "unknown", r->inno_version ? r->inno_version : "");
    smg_buf_appendf(&b, "- **Veredicto: %s**\n", smg_verdict_debug_str(r->verdict));
    smg_buf_appendf(&b, "- ClamAV: %s — %s — %zu detecciones\n",
                    r->clamav.version ? r->clamav.version : "-",
                    r->clamav.status ? r->clamav.status : "-", r->clamav.detections.len);
    smg_buf_appendf(&b, "- YARA: %s — %s — %zu coincidencias\n",
                    r->yara.version ? r->yara.version : "-",
                    r->yara.status ? r->yara.status : "-", r->yara.detections.len);
    smg_buf_appendf(&b, "- Consulta de hashes en línea: %s\n\n## Hallazgos\n\n", r->online ? "sí" : "no");
    for (size_t i = 0; i < r->finding_count; i++) {
        smg_buf_appendf(&b, "- [%s] **%s**: ", smg_severity_debug_str(r->findings[i].severity), r->findings[i].kind);
        for (const char *p = r->findings[i].detail; *p; p++) {
            if (*p == '|') smg_buf_append_str(&b, "\\|");
            else smg_buf_append_ch(&b, *p);
        }
        smg_buf_append_ch(&b, '\n');
    }
    smg_buf_append_str(&b, "\n## [Run] (lo que el setup ejecutaría)\n\n| Fase | Programa | Parámetros | postinstall | unchecked | skipifsilent |\n|---|---|---|---|---|---|\n");
    for (size_t i = 0; i < r->run_count; i++) {
        const smg_run_info_t *ri = &r->run_entries[i];
        smg_buf_appendf(&b, "| %s | `%s` | `%s` | %s | %s | %s |\n",
                        ri->phase, ri->program, ri->parameters,
                        ri->postinstall ? "sí" : "no", ri->unchecked ? "sí" : "no", ri->skip_if_silent ? "sí" : "no");
    }
    smg_buf_append_str(&b, "\n## [Registry]\n\n");
    for (size_t i = 0; i < r->registry_count; i++) {
        smg_buf_appendf(&b, "- `%s\\%s` `%s` = `%s`\n", r->registry[i].root, r->registry[i].key, r->registry[i].name, r->registry[i].value);
    }
    if (r->code.present) {
        smg_buf_appendf(&b, "\n## [Code] (%zu líneas de desensamblado)\n\n", r->code.instructions);
        for (size_t i = 0; i < r->code.urls.len; i++) smg_buf_appendf(&b, "- URL: %s\n", r->code.urls.items[i]);
    }
    smg_buf_append_str(&b, "\n## Archivos embebidos\n\n| Destino | Tamaño | SHA256 | PE | hashlookup |\n|---|---:|---|---|---|\n");
    for (size_t i = 0; i < r->embedded_count; i++) {
        smg_buf_appendf(&b, "| `%s` | %llu | `%s` | %s | %s |\n",
                        r->embedded[i].destination, (unsigned long long)r->embedded[i].size,
                        r->embedded[i].sha256, r->embedded[i].pe ? "sí" : "no",
                        r->embedded[i].hashlookup ? r->embedded[i].hashlookup : "-");
    }
    smg_buf_append_str(&b, "\n## Lo que este análisis no puede ver\n\n");
    for (size_t i = 0; i < r->blind_spots.len; i++) {
        smg_buf_appendf(&b, "- %s\n", r->blind_spots.items[i]);
    }
    return smg_buf_detach_cstr(&b);
}

bool smg_scan_cached(const char *setup_path, smg_scan_report_t *out) {
    char sha[65];
    smg_err_t err = smg_sha256_file(setup_path, sha);
    if (!smg_is_ok(err)) { smg_err_free(&err); return false; }

    char *root = NULL;
    err = smg_data_root(&root);
    if (!smg_is_ok(err)) { smg_err_free(&err); return false; }
    char *rpath = smg_asprintf("%s/scans/%s/report.json", root, sha);
    free(root);

    yyjson_doc *doc = NULL;
    err = smg_json_read_file(rpath, &doc);
    free(rpath);
    if (!smg_is_ok(err)) { smg_err_free(&err); return false; }

    smg_scan_report_t tmp;
    err = smg_scan_report_from_json(yyjson_doc_get_root(doc), &tmp);
    yyjson_doc_free(doc);
    if (!smg_is_ok(err)) { smg_err_free(&err); return false; }

    char *ck = smg_scan_cache_key();
    bool hit = !tmp.online &&
               tmp.cache_key && strcmp(tmp.cache_key, ck) == 0 &&
               strcmp(tmp.setup_sha256, sha) == 0 &&
               tmp.extracted_to && smg_path_is_dir(tmp.extracted_to);
    free(ck);
    if (hit) {
        *out = tmp;
        return true;
    }
    smg_scan_report_free(&tmp);
    return false;
}

smg_err_t smg_scan_persist(const smg_scan_report_t *r, char **out_report_path) {
    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) return err;
    char *rpath = smg_asprintf("%s/scans/%s/report.json", root, r->setup_sha256);
    free(root);
    yyjson_mut_doc *doc = smg_scan_report_to_json(r);
    err = smg_json_write_file(rpath, doc, true);
    yyjson_mut_doc_free(doc);
    if (smg_is_ok(err) && out_report_path) *out_report_path = rpath;
    else free(rpath);
    return err;
}

smg_err_t smg_scan_cli(int argc, char **argv) {
    const char *setup = NULL, *report_path = NULL;
    bool json = false, online = false;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) json = true;
        else if (strcmp(argv[i], "--online") == 0) online = true;
        else if (strcmp(argv[i], "--report") == 0 && i + 1 < argc) report_path = argv[++i];
        else if (!setup) setup = argv[i];
        else return smg_err_new(2, "argumento inesperado: %s", argv[i]);
    }
    if (!setup) return smg_err_new(2, "uso: smg scan <SETUP> [--json] [--report RUTA] [--online]");

    smg_scan_report_t rep;
    smg_err_t err = smg_scan_collect_in(setup, online, NULL, &rep);
    if (!smg_is_ok(err)) return err;

    smg_err_t perr = smg_scan_persist(&rep, NULL);
    smg_err_free(&perr);

    if (report_path) {
        char *md = smg_scan_markdown(&rep);
        err = smg_atomic_write(report_path, md, strlen(md), 0644);
        free(md);
        if (!smg_is_ok(err)) { smg_scan_report_free(&rep); return err; }
    }

    if (json) {
        yyjson_mut_doc *doc = smg_scan_report_to_json(&rep);
        err = smg_json_print_stdout(doc, true);
        yyjson_mut_doc_free(doc);
    } else {
        char *sum = smg_scan_summary(&rep);
        fputs(sum, stdout);
        fflush(stdout);
        free(sum);
    }

    smg_verdict_t v = rep.verdict;
    smg_scan_report_free(&rep);
    if (!smg_is_ok(err)) return err;
    if (v == SMG_VERDICT_ROJO) {
        return smg_err_new(51, "veredicto rojo; revisa los hallazgos antes de instalar (install exige --accept-risk)");
    }
    return SMG_OK;
}

smg_err_t smg_rules_cli(int argc, char **argv) {
    if (argc < 1) return smg_err_new(2, "uso: smg rules <update|status>");
    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) return err;

    if (strcmp(argv[0], "status") == 0) {
        char *yver = tool_first_line("yara", "--version");
        char *cver = tool_first_line("clamscan", "--version");
        char *rjson = smg_path_join(root, "yara/rules.json");
        char *tag = NULL;
        yyjson_doc *doc = NULL;
        smg_err_t jerr = smg_json_read_file(rjson, &doc);
        free(rjson);
        if (smg_is_ok(jerr)) {
            const char *t = smg_json_get_str(yyjson_doc_get_root(doc), "tag");
            if (t) tag = smg_strdup(t);
            yyjson_doc_free(doc);
        } else {
            smg_err_free(&jerr);
        }
        printf("YARA: %s | reglas: %s | ClamAV: %s\n",
               yver ? yver : "no instalado",
               tag ? tag : "ninguna (smg rules update)",
               cver ? cver : "no instalado");
        free(yver); free(cver); free(tag); free(root);
        return SMG_OK;
    }

    if (strcmp(argv[0], "update") == 0) {
        int code = 0;
        char *body = NULL;
        if (!http_get_status_body("https://api.github.com/repos/YARAHQ/yara-forge/releases/latest", NULL, &code, &body)) {
            free(root);
            return smg_err_new(20, "no se pudo consultar GitHub; revisa la red");
        }
        if (code != 200 || !body) {
            free(body); free(root);
            return smg_err_new(20, "GitHub respondió %d", code);
        }
        yyjson_doc *doc = yyjson_read(body, strlen(body), 0);
        free(body);
        if (!doc) { free(root); return smg_err_new(20, "respuesta de GitHub inválida"); }

        yyjson_val *r = yyjson_doc_get_root(doc);
        char *tag = smg_strdup(smg_json_get_str(r, "tag_name"));
        char *dl_url = NULL, *exp_sha = NULL;
        yyjson_val *assets = yyjson_obj_get(r, "assets");
        if (assets && yyjson_is_arr(assets)) {
            size_t idx, max;
            yyjson_val *a;
            yyjson_arr_foreach(assets, idx, max, a) {
                const char *an = smg_json_get_str(a, "name");
                if (an && strcmp(an, "yara-forge-rules-core.zip") == 0) {
                    dl_url = smg_strdup(smg_json_get_str(a, "browser_download_url"));
                    const char *dig = smg_json_get_str(a, "digest");
                    if (dig && smg_str_starts(dig, "sha256:")) exp_sha = smg_str_lower_dup(dig + 7);
                    break;
                }
            }
        }
        yyjson_doc_free(doc);

        if (!dl_url) { free(tag); free(exp_sha); free(root); return smg_err_new(21, "la release no trae yara-forge-rules-core.zip"); }
        if (!smg_is_hex_len(exp_sha, 64)) { free(tag); free(dl_url); free(exp_sha); free(root); return smg_err_new(21, "la release no publica SHA256 del zip"); }

        char *yara_dir = smg_path_join(root, "yara");
        err = smg_mkdir_p(yara_dir, 0755);
        char *work = NULL;
        if (smg_is_ok(err)) err = smg_mktemp_dir_in(yara_dir, ".rules-", &work);

        if (smg_is_ok(err)) {
            char *zip_path = smg_path_join(work, "rules.zip");
            const char *cargv[] = { "curl", "-fsSL", "--proto", "=https", "--max-time", "300", "-o", zip_path, dl_url, NULL };
            if (!smg_proc_ok(cargv, 310000)) {
                err = smg_err_new(20, "descarga de reglas fallida");
            } else {
                char got[65];
                err = smg_sha256_file(zip_path, got);
                if (smg_is_ok(err) && strcmp(got, exp_sha) != 0) {
                    err = smg_err_new(21, "SHA256 de reglas: esperado %s, obtenido %s", exp_sha, got);
                }
            }

            char *yar_path = smg_path_join(work, "rules.yar");
            char *yarc_tmp = smg_path_join(work, "rules.yarc");
            if (smg_is_ok(err)) {
                err = extract_first_yar_from_zip(zip_path, yar_path);
            }

            if (smg_is_ok(err)) {
                const char *yc_argv[] = { "yarac", "-w", yar_path, yarc_tmp, NULL };
                if (!smg_proc_ok(yc_argv, 300000)) {
                    err = smg_err_new(22, "yarac no pudo compilar las reglas; ¿está instalado yara?");
                }
            }

            if (smg_is_ok(err)) {
                char *final_yarc = smg_path_join(yara_dir, "yara-forge-rules-core.yarc");
                if (rename(yarc_tmp, final_yarc) != 0) {
                    err = smg_err_io("publicar reglas YARA", final_yarc, errno);
                }
                free(final_yarc);
            }
            if (smg_is_ok(err)) {
                yyjson_mut_doc *md = yyjson_mut_doc_new(NULL);
                yyjson_mut_val *mo = yyjson_mut_obj(md);
                yyjson_mut_doc_set_root(md, mo);
                yyjson_mut_obj_add_str(md, mo, "tag", tag ? tag : "");
                yyjson_mut_obj_add_str(md, mo, "zip_sha256", exp_sha);
                yyjson_mut_obj_add_str(md, mo, "source", dl_url);
                char *rjson = smg_path_join(yara_dir, "rules.json");
                err = smg_json_write_file(rjson, md, false);
                free(rjson);
                yyjson_mut_doc_free(md);
            }
            if (smg_is_ok(err)) {
                printf("Reglas YARA-Forge core %s instaladas (SHA256 verificado)\n", tag ? tag : "");
            }

            free(zip_path); free(yar_path); free(yarc_tmp);
            smg_rm_rf(work);
            free(work);
        }
        free(yara_dir); free(tag); free(dl_url); free(exp_sha); free(root);
        return err;
    }

    free(root);
    return smg_err_new(2, "subcomando rules desconocido: %s", argv[0]);
}
