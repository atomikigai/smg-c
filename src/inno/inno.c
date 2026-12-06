/* SPDX-License-Identifier: GPL-3.0-only */
/* Native C17 Inno Setup 4.x–7.0.x binary parser & O(1)-RAM streaming extractor.
 * - Uses AVX2 smg_find_e8e9() for Call-Instruction filters (4108/5200/5309)
 * - Uses PCLMULQDQ/VPCLMULQDQ IEEE CRC-32 for header block verification
 * - Supports Stored, Zlib (zlib-ng), LZMA1, LZMA2 (liblzma), embedded & external slices.
 */
#include "inno/inno.h"
#include "inno/pascalscript.h"
#include "inno/pe.h"
#include "common/smg_crypto.h"
#include "common/smg_fs.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <lzma.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

/* =========================================================================
 * Compact SHA-1 (needed for Inno Setup 5.3.9..6.3.x FileLocation checksums)
 * ========================================================================= */
typedef struct {
    uint32_t st[5];
    uint64_t total;
    uint8_t  buf[64];
    size_t   len;
} inno_sha1_t;

static inline uint32_t s1_rol(uint32_t v, unsigned n) { return (v << n) | (v >> (32u - n)); }

static void sha1_init(inno_sha1_t *c) {
    c->st[0] = 0x67452301u; c->st[1] = 0xEFCDAB89u; c->st[2] = 0x98BADCFEu;
    c->st[3] = 0x10325476u; c->st[4] = 0xC3D2E1F0u;
    c->total = 0; c->len = 0;
}

static void sha1_block(uint32_t st[5], const uint8_t p[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    }
    for (int i = 16; i < 80; i++) {
        w[i] = s1_rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | (~b & d); k = 0x5A827999u; }
        else if (i < 40) { f = b ^ c ^ d;          k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
        else             { f = b ^ c ^ d;          k = 0xCA62C1D6u; }
        uint32_t t = s1_rol(a, 5) + f + e + k + w[i];
        e = d; d = c; c = s1_rol(b, 30); b = a; a = t;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e;
}

static void sha1_update(inno_sha1_t *c, const uint8_t *p, size_t n) {
    c->total += n;
    if (c->len > 0) {
        size_t take = 64 - c->len;
        if (take > n) take = n;
        memcpy(c->buf + c->len, p, take);
        c->len += take; p += take; n -= take;
        if (c->len == 64) { sha1_block(c->st, c->buf); c->len = 0; }
    }
    while (n >= 64) { sha1_block(c->st, p); p += 64; n -= 64; }
    if (n > 0) { memcpy(c->buf, p, n); c->len = n; }
}

static void sha1_final(inno_sha1_t *c, uint8_t out[20]) {
    uint64_t bits = c->total * 8ULL;
    uint8_t pad[128];
    size_t plen = (c->len < 56) ? (56 - c->len) : (120 - c->len);
    memset(pad, 0, plen);
    pad[0] = 0x80u;
    for (int i = 0; i < 8; i++) pad[plen + (size_t)i] = (uint8_t)(bits >> (56 - i * 8));
    sha1_update(c, pad, plen + 8);
    for (int i = 0; i < 5; i++) {
        out[i * 4]     = (uint8_t)(c->st[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c->st[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c->st[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(c->st[i]);
    }
}

/* =========================================================================
 * Version & Helper macros
 * ========================================================================= */
#define VER(a, b, c, d) ((((uint32_t)(a)) << 24) | (((uint32_t)(b)) << 16) | (((uint32_t)(c)) << 8) | ((uint32_t)(d)))

typedef struct {
    uint8_t  maj, min, pat, rev;
    uint32_t num;
    bool     unicode;
    bool     isx;
    bool     bits16;
} inno_ver_t;

static bool ver_is_blackbox(const inno_ver_t *v) {
    return v->unicode && (v->num == VER(5, 3, 10, 0) || v->num == VER(5, 4, 2, 0) || v->num == VER(5, 5, 0, 0));
}

static bool parse_version_sig(const uint8_t raw[64], inno_ver_t *out) {
    memset(out, 0, sizeof(*out));
    size_t len = 64;
    while (len > 0 && raw[len - 1] == '\0') len--;
    const uint8_t *lp = memchr(raw, '(', len);
    if (!lp) return false;
    size_t off = (size_t)(lp - raw) + 1;
    const uint8_t *rp = memchr(raw + off, ')', len - off);
    if (!rp) return false;

    char vbuf[64];
    size_t vlen = (size_t)(rp - (raw + off));
    if (vlen == 0 || vlen >= sizeof(vbuf)) return false;
    memcpy(vbuf, raw + off, vlen);
    vbuf[vlen] = '\0';

    unsigned p[4] = { 0, 0, 0, 0 };
    int idx = 0;
    const char *s = vbuf;
    while (*s && idx < 4) {
        if (!isdigit((unsigned char)*s)) return false;
        unsigned val = 0;
        while (isdigit((unsigned char)*s)) {
            val = val * 10u + (unsigned)(*s - '0');
            if (val > 255u) return false;
            s++;
        }
        p[idx++] = val;
        if (*s == '.') s++;
        else if (*s != '\0') return false;
    }
    if (idx < 3 || *s != '\0') return false;

    out->maj = (uint8_t)p[0];
    out->min = (uint8_t)p[1];
    out->pat = (uint8_t)p[2];
    out->rev = (uint8_t)p[3];
    out->num = VER(out->maj, out->min, out->pat, out->rev);

    if (out->maj > 6 || (out->maj == 6 && out->min >= 3)) {
        out->unicode = true;
        return true;
    }

    size_t rem_off = (size_t)(rp - raw) + 1;
    size_t rem_len = len - rem_off;
    const uint8_t *rem = raw + rem_off;
    const uint8_t *lp2 = memchr(rem, '(', rem_len);
    if (lp2) {
        size_t o2 = (size_t)(lp2 - rem) + 1;
        const uint8_t *rp2 = memchr(rem + o2, ')', rem_len - o2);
        if (rp2 && (size_t)(rp2 - (rem + o2)) == 1 &&
            (rem[o2] == 'u' || rem[o2] == 'U')) {
            out->unicode = true;
        }
    }
    if (smg_memmem(rem, rem_len, (const uint8_t *)"ISX", 3) != NULL ||
        smg_memmem(raw, len, (const uint8_t *)"Inno Setup Extensions", 21) != NULL) {
        out->isx = true;
    }
    return true;
}

static char *format_version_str(const inno_ver_t *v) {
    if (v->rev != 0) {
        return smg_asprintf("%u.%u.%u.%u%s", v->maj, v->min, v->pat, v->rev,
                            v->unicode ? " (u)" : "");
    }
    return smg_asprintf("%u.%u.%u%s", v->maj, v->min, v->pat,
                        v->unicode ? " (u)" : "");
}

/* =========================================================================
 * SetupLoader discovery (Legacy 0x30 or PE RT_RCDATA ID 11111)
 * ========================================================================= */
typedef struct {
    uint64_t header_offset;
    uint64_t data_offset;
} inno_loader_t;

static bool parse_setup_loader_table(const uint8_t *buf, size_t len, inno_loader_t *out) {
    if (len < 12) return false;
    static const struct { uint8_t sig[12]; uint32_t ver; } sigs[] = {
        { { 'r','D','l','P','t','S','0','2',0x87,'e','V','x' }, VER(1,2,10,0) },
        { { 'r','D','l','P','t','S','0','4',0x87,'e','V','x' }, VER(4,0,0,0)  },
        { { 'r','D','l','P','t','S','0','5',0x87,'e','V','x' }, VER(4,0,3,0)  },
        { { 'r','D','l','P','t','S','0','6',0x87,'e','V','x' }, VER(4,0,10,0) },
        { { 'r','D','l','P','t','S','0','7',0x87,'e','V','x' }, VER(4,1,6,0)  },
        { { 'r','D','l','P','t','S',0xCD,0xE6,0xD7,'{',0x0B,'*' }, VER(5,1,5,0) },
        { { 'n','S','5','W','7','d','T',0x83,0xAA,0x1B,0x0F,'j' }, VER(5,1,5,0) },
    };
    uint32_t lver = 0;
    bool matched = false;
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
        if (memcmp(buf, sigs[i].sig, 12) == 0) {
            lver = sigs[i].ver;
            matched = true;
            break;
        }
    }
    if (!matched) return false;

    smg_crc32_t crc;
    smg_crc32_init(&crc, SMG_CRC_IEEE);
    smg_crc32_update(&crc, buf, 12);
    size_t pos = 12;

    uint32_t rev = 0;
    if (lver >= VER(5, 1, 5, 0)) {
        if (pos + 4 > len) return false;
        rev = smg_rd32_le(buf + pos);
        smg_crc32_update(&crc, buf + pos, 4);
        pos += 4;
    }

    size_t off_sz = (rev >= 2) ? 8 : 4;
    /* TotalSize + OffsetEXE */
    if (pos + off_sz * 2 > len) return false;
    smg_crc32_update(&crc, buf + pos, off_sz * 2);
    pos += off_sz * 2;

    if (lver < VER(4, 1, 6, 0)) {
        if (pos + 4 > len) return false;
        smg_crc32_update(&crc, buf + pos, 4);
        pos += 4;
    }
    /* exe_uncompressed_size + exe_checksum */
    if (pos + 8 > len) return false;
    smg_crc32_update(&crc, buf + pos, 8);
    pos += 8;

    if (lver < VER(4, 0, 0, 0)) {
        /* message_offset excluded from CRC32 */
        if (pos + 4 > len) return false;
        pos += 4;
    }

    if (pos + off_sz * 2 > len) return false;
    uint64_t hdr_off = (rev >= 2) ? smg_rd64_le(buf + pos) : (uint64_t)smg_rd32_le(buf + pos);
    smg_crc32_update(&crc, buf + pos, off_sz);
    pos += off_sz;
    uint64_t dat_off = (rev >= 2) ? smg_rd64_le(buf + pos) : (uint64_t)smg_rd32_le(buf + pos);
    smg_crc32_update(&crc, buf + pos, off_sz);
    pos += off_sz;

    if (rev >= 2) {
        if (pos + 4 > len) return false;
        smg_crc32_update(&crc, buf + pos, 4);
        pos += 4;
    }

    if (lver >= VER(4, 0, 10, 0)) {
        if (pos + 4 > len) return false;
        uint32_t expected = smg_rd32_le(buf + pos);
        if (smg_crc32_final(&crc) != expected) return false;
    }

    out->header_offset = hdr_off;
    out->data_offset = dat_off;
    return true;
}

static bool find_setup_loader(int fd, uint64_t file_size, inno_loader_t *out) {
    /* 1. Try legacy offset 0x30 */
    if (file_size >= 0x3C) {
        uint8_t leg[12];
        if (pread(fd, leg, 12, 0x30) == 12 && memcmp(leg, "Inno", 4) == 0) {
            uint32_t toff = smg_rd32_le(leg + 4);
            uint32_t ntoff = smg_rd32_le(leg + 8);
            if (toff == ~ntoff && (uint64_t)toff < file_size) {
                uint8_t tbl[128];
                size_t want = file_size - toff < sizeof(tbl) ? (size_t)(file_size - toff) : sizeof(tbl);
                ssize_t r = pread(fd, tbl, want, (off_t)toff);
                if (r > 0 && parse_setup_loader_table(tbl, (size_t)r, out)) {
                    return true;
                }
            }
        }
    }

    /* 2. Try PE RT_RCDATA ID 11111 via zero-copy mmap (no 2-32 MiB heap copy!) */
    size_t pe_cap = file_size < (32ULL << 20) ? (size_t)file_size : (32ULL << 20);
    if (pe_cap <= 64) return false;
    void *mapped = mmap(NULL, pe_cap, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapped == MAP_FAILED) return false;
    bool ok = false;
    uint64_t roff = 0;
    uint32_t rsz = 0;
    if (smg_pe_find_rcdata((const uint8_t *)mapped, pe_cap, 11111u, &roff, &rsz)) {
        ok = parse_setup_loader_table((const uint8_t *)mapped + roff, rsz, out);
    }
    munmap(mapped, pe_cap);
    return ok;
}

/* =========================================================================
 * InnoBlockReader + Header Stream Decompressor
 * ========================================================================= */
static smg_err_t read_header_stream(int fd, uint64_t file_size, uint64_t *io_off,
                                    const inno_ver_t *v, smg_buf_t *out) {
    smg_buf_init(out);
    uint64_t pos = *io_off;
    uint8_t shdr[16];
    size_t shdr_len = (v->num >= VER(6, 7, 0, 0)) ? 13 : ((v->num >= VER(4, 0, 9, 0)) ? 9 : 12);
    if (pos > file_size || file_size - pos < shdr_len) {
        return smg_err_new(44, "cabecera de stream Inno truncada");
    }
    if (pread(fd, shdr, shdr_len, (off_t)pos) != (ssize_t)shdr_len) {
        return smg_err_new(44, "no se pudo leer la cabecera de stream Inno");
    }
    pos += shdr_len;

    uint32_t exp_crc = smg_rd32_le(shdr);
    if (smg_crc32_oneshot(SMG_CRC_IEEE, shdr + 4, shdr_len - 4) != exp_crc) {
        return smg_err_new(44, "CRC inválido en la cabecera de stream Inno");
    }

    uint64_t stream_size = 0;
    smg_inno_comp_t mode = INNO_COMP_STORED;
    if (v->num >= VER(4, 0, 9, 0)) {
        uint8_t comp = 0;
        if (v->num >= VER(6, 7, 0, 0)) {
            stream_size = smg_rd64_le(shdr + 4);
            comp = shdr[12];
        } else {
            stream_size = smg_rd32_le(shdr + 4);
            comp = shdr[8];
        }
        if (comp) mode = (v->num >= VER(4, 1, 6, 0)) ? INNO_COMP_LZMA1 : INNO_COMP_ZLIB;
    } else {
        int32_t csz = (int32_t)smg_rd32_le(shdr + 4);
        uint32_t usz = smg_rd32_le(shdr + 8);
        uint64_t raw = (csz == -1) ? (uint64_t)usz : (uint64_t)(uint32_t)csz;
        mode = (csz == -1) ? INNO_COMP_STORED : INNO_COMP_ZLIB;
        uint64_t blocks = (raw + 4095ULL) / 4096ULL;
        stream_size = raw + blocks * 4ULL;
    }

    if (stream_size > (64ULL << 20) || pos > file_size || stream_size > file_size - pos) {
        return smg_err_new(44, "tamaño de stream Inno fuera de rango");
    }
    *io_off = pos + stream_size;

    /* Read and verify all CRC-32 framed 4 KiB blocks */
    uint8_t *raw = malloc((size_t)stream_size + 1);
    if (!raw) return smg_err_new(24, "sin memoria");
    if (pread(fd, raw, (size_t)stream_size, (off_t)pos) != (ssize_t)stream_size) {
        free(raw);
        return smg_err_new(44, "no se pudo leer los bloques de cabecera Inno");
    }

    smg_buf_t unframed;
    smg_buf_init(&unframed);
    smg_buf_reserve(&unframed, (size_t)stream_size);

    size_t rp = 0;
    while (rp < (size_t)stream_size) {
        if ((size_t)stream_size - rp < 4) {
            free(raw); smg_buf_free(&unframed);
            return smg_err_new(44, "bloque de cabecera Inno truncado");
        }
        uint32_t bcrc = smg_rd32_le(raw + rp);
        rp += 4;
        size_t rem = (size_t)stream_size - rp;
        size_t take = rem < 4096 ? rem : 4096;
        if (take == 0) {
            free(raw); smg_buf_free(&unframed);
            return smg_err_new(44, "bloque de cabecera Inno vacío");
        }
        if (smg_crc32_oneshot(SMG_CRC_IEEE, raw + rp, take) != bcrc) {
            free(raw); smg_buf_free(&unframed);
            return smg_err_new(44, "CRC inválido en bloque de cabecera Inno");
        }
        if (!smg_buf_append(&unframed, raw + rp, take)) {
            free(raw); smg_buf_free(&unframed);
            return smg_err_new(24, "sin memoria");
        }
        rp += take;
    }
    free(raw);

    if (mode == INNO_COMP_STORED) {
        *out = unframed;
        return SMG_OK;
    }

    /* Decompress Zlib or LZMA1 */
    uint8_t chunk[65536];
    if (mode == INNO_COMP_ZLIB) {
        z_stream zs;
        memset(&zs, 0, sizeof(zs));
        if (inflateInit(&zs) != Z_OK) {
            smg_buf_free(&unframed);
            return smg_err_new(44, "no se pudo iniciar descompresor zlib Inno");
        }
        zs.next_in = unframed.data;
        zs.avail_in = (uInt)unframed.len;
        int zret = Z_OK;
        while (zret != Z_STREAM_END) {
            zs.next_out = chunk;
            zs.avail_out = sizeof(chunk);
            zret = inflate(&zs, Z_NO_FLUSH);
            if (zret != Z_OK && zret != Z_STREAM_END) {
                inflateEnd(&zs); smg_buf_free(&unframed); smg_buf_free(out);
                return smg_err_new(44, "error descomprimiendo cabecera zlib Inno");
            }
            size_t got = sizeof(chunk) - zs.avail_out;
            if (got > 0 && !smg_buf_append(out, chunk, got)) {
                inflateEnd(&zs); smg_buf_free(&unframed); smg_buf_free(out);
                return smg_err_new(24, "sin memoria");
            }
            if (out->len > (128ULL << 20)) {
                inflateEnd(&zs); smg_buf_free(&unframed); smg_buf_free(out);
                return smg_err_new(44, "cabecera Inno demasiado grande");
            }
        }
        inflateEnd(&zs);
        smg_buf_free(&unframed);
        return SMG_OK;
    }

    /* LZMA1 with 5-byte LzmaStreamHeader */
    if (unframed.len < 5) {
        smg_buf_free(&unframed);
        return smg_err_new(44, "cabecera LZMA1 Inno truncada");
    }
    uint8_t prop = unframed.data[0];
    uint32_t dict = smg_rd32_le(unframed.data + 1);
    if (prop >= 225) {
        smg_buf_free(&unframed);
        return smg_err_new(44, "propiedades LZMA1 Inno inválidas");
    }
    lzma_options_lzma opt;
    lzma_lzma_preset(&opt, 0);
    opt.lc = prop % 9u;
    uint32_t rem_p = prop / 9u;
    opt.lp = rem_p % 5u;
    opt.pb = rem_p / 5u;
    opt.dict_size = dict < 4096u ? 4096u : dict;
    lzma_filter filters[2] = {
        { .id = LZMA_FILTER_LZMA1, .options = &opt },
        { .id = LZMA_VLI_UNKNOWN, .options = NULL }
    };
    lzma_stream ls = LZMA_STREAM_INIT;
    if (lzma_raw_decoder(&ls, filters) != LZMA_OK) {
        smg_buf_free(&unframed);
        return smg_err_new(44, "no se pudo iniciar descompresor LZMA1 Inno");
    }
    ls.next_in = unframed.data + 5;
    ls.avail_in = unframed.len - 5;
    for (;;) {
        ls.next_out = chunk;
        ls.avail_out = sizeof(chunk);
        lzma_ret lret = lzma_code(&ls, LZMA_FINISH);
        size_t got = sizeof(chunk) - ls.avail_out;
        if (got > 0 && !smg_buf_append(out, chunk, got)) {
            lzma_end(&ls); smg_buf_free(&unframed); smg_buf_free(out);
            return smg_err_new(24, "sin memoria");
        }
        if (lret == LZMA_STREAM_END) break;
        if (lret != LZMA_OK || out->len > (128ULL << 20)) {
            lzma_end(&ls); smg_buf_free(&unframed); smg_buf_free(out);
            return smg_err_new(44, "error descomprimiendo cabecera LZMA1 Inno");
        }
        if (ls.avail_in == 0 && got == 0) break;
    }
    lzma_end(&ls);
    smg_buf_free(&unframed);
    return SMG_OK;
}

/* =========================================================================
 * Cursor & Delphi FlagReader for Primary/Secondary streams
 * ========================================================================= */
typedef struct {
    const uint8_t *p;
    size_t         len;
    size_t         pos;
    inno_ver_t     v;
} inno_cur_t;

static inline size_t ic_rem(const inno_cur_t *c) { return c->len - c->pos; }

static bool ic_u8(inno_cur_t *c, uint8_t *out) {
    if (ic_rem(c) < 1) return false;
    *out = c->p[c->pos++];
    return true;
}

static bool ic_u16(inno_cur_t *c, uint16_t *out) {
    if (ic_rem(c) < 2) return false;
    *out = smg_rd16_le(c->p + c->pos);
    c->pos += 2;
    return true;
}

static bool ic_u32(inno_cur_t *c, uint32_t *out) {
    if (ic_rem(c) < 4) return false;
    *out = smg_rd32_le(c->p + c->pos);
    c->pos += 4;
    return true;
}

static bool ic_u64(inno_cur_t *c, uint64_t *out) {
    if (ic_rem(c) < 8) return false;
    *out = smg_rd64_le(c->p + c->pos);
    c->pos += 8;
    return true;
}

static bool ic_skip(inno_cur_t *c, size_t n) {
    if (n > ic_rem(c)) return false;
    c->pos += n;
    return true;
}

static bool ic_pstr_raw(inno_cur_t *c, const uint8_t **out_ptr, uint32_t *out_len) {
    uint32_t n = 0;
    if (!ic_u32(c, &n) || n > ic_rem(c)) return false;
    if (out_ptr) *out_ptr = c->p + c->pos;
    if (out_len) *out_len = n;
    c->pos += n;
    return true;
}

static bool ic_pstr_skip(inno_cur_t *c) {
    return ic_pstr_raw(c, NULL, NULL);
}

static bool ic_pstr_decode(inno_cur_t *c, bool force_ansi, char **out) {
    const uint8_t *raw = NULL;
    uint32_t n = 0;
    if (!ic_pstr_raw(c, &raw, &n)) return false;
    if (!out) return true;
    if (n == 0) {
        *out = NULL;
        return true;
    }
    if (!force_ansi && c->v.unicode) {
        *out = smg_utf16le_to_utf8(raw, n);
    } else {
        *out = smg_win1252_to_utf8(raw, n);
    }
    return *out != NULL;
}

static bool ic_skip_win_ver_range(inno_cur_t *c) {
    return ic_skip(c, (c->v.num >= VER(1, 3, 19, 0)) ? 20 : 8);
}

static bool ic_skip_condition(inno_cur_t *c) {
    const inno_ver_t *v = &c->v;
    if (v->num >= VER(2, 0, 0, 0) || (v->isx && v->num >= VER(1, 3, 8, 0))) {
        if (!ic_pstr_skip(c)) return false;
    }
    if (v->num >= VER(2, 0, 0, 0) || (v->isx && v->num >= VER(1, 3, 17, 0))) {
        if (!ic_pstr_skip(c)) return false;
    }
    if (v->num >= VER(4, 0, 1, 0)) {
        if (!ic_pstr_skip(c)) return false;
    }
    if (v->num >= VER(4, 0, 0, 0) || (v->isx && v->num >= VER(1, 3, 24, 0))) {
        if (!ic_pstr_skip(c)) return false;
    }
    if (v->num >= VER(4, 1, 0, 0)) {
        if (!ic_pstr_skip(c) || !ic_pstr_skip(c)) return false;
    }
    return true;
}

typedef struct {
    inno_cur_t *c;
    uint8_t     cur_byte;
    unsigned    bit_pos;    /* 0..7; 0 means need to fetch next byte */
    size_t      bytes_read;
    bool        ok;
} flag_rd_t;

static void fr_init(flag_rd_t *f, inno_cur_t *c) {
    f->c = c;
    f->cur_byte = 0;
    f->bit_pos = 0;
    f->bytes_read = 0;
    f->ok = true;
}

static bool fr_bit(flag_rd_t *f) {
    if (!f->ok) return false;
    if (f->bit_pos == 0) {
        if (!ic_u8(f->c, &f->cur_byte)) {
            f->ok = false;
            return false;
        }
        f->bytes_read++;
    }
    bool set = (((unsigned)f->cur_byte >> f->bit_pos) & 1u) != 0;
    f->bit_pos = (f->bit_pos + 1u) & 7u;
    return set;
}

static void fr_skip_bits(flag_rd_t *f, unsigned n) {
    for (unsigned i = 0; i < n; i++) (void)fr_bit(f);
}

static bool fr_finish(flag_rd_t *f, size_t pad_min) {
    if (!f->ok) return false;
    if (pad_min > 0) {
        if (f->bytes_read < pad_min) {
            if (!ic_skip(f->c, pad_min - f->bytes_read)) return false;
        }
    } else if (f->bytes_read == 3) {
        if (!ic_skip(f->c, 1)) return false;
    }
    return true;
}

static const char *reg_root_name(uint32_t r) {
    switch (r & ~0x80000000u) {
    case 0: return "HKEY_CLASSES_ROOT";
    case 1: return "HKEY_CURRENT_USER";
    case 2: return "HKEY_LOCAL_MACHINE";
    case 3: return "HKEY_USERS";
    case 4: return "HKEY_PERFORMANCE_DATA";
    case 5: return "HKEY_CURRENT_CONFIG";
    case 6: return "HKEY_DYNAMIC_DATA";
    default: return "Unset";
    }
}

static bool read_wizard(inno_cur_t *c, smg_inno_comp_t comp, bool encryption_used, smg_inno_t *out) {
    const inno_ver_t *v = &c->v;
    /* images */
    int32_t cnt = 1;
    if (v->num >= VER(5, 6, 0, 0)) {
        uint32_t raw = 0;
        if (!ic_u32(c, &raw)) return false;
        cnt = (int32_t)raw;
    }
    if (cnt > 0) {
        for (int32_t i = 0; i < cnt; i++) {
            const uint8_t *p = NULL;
            uint32_t n = 0;
            if (!ic_pstr_raw(c, &p, &n)) return false;
            if (i == 0 && n > 0 && !out->wizard_image0) {
                out->wizard_image0 = malloc(n);
                if (out->wizard_image0) {
                    memcpy(out->wizard_image0, p, n);
                    out->wizard_image0_len = n;
                }
            }
        }
    }
    /* Helper lambda-style macro for other image lists */
    #define SKIP_IMG_LIST() do { \
        int32_t _cnt = 1; \
        if (v->num >= VER(5, 6, 0, 0)) { \
            uint32_t _raw = 0; if (!ic_u32(c, &_raw)) return false; _cnt = (int32_t)_raw; \
        } \
        for (int32_t _i = 0; _i < _cnt; _i++) { if (!ic_pstr_skip(c)) return false; } \
    } while (0)

    if (v->num >= VER(2, 0, 0, 0) || v->isx) SKIP_IMG_LIST();
    if (v->num >= VER(6, 7, 0, 0)) SKIP_IMG_LIST();
    if (v->num >= VER(6, 6, 0, 0)) { SKIP_IMG_LIST(); SKIP_IMG_LIST(); }
    if (v->num >= VER(6, 7, 0, 0)) SKIP_IMG_LIST();
    #undef SKIP_IMG_LIST

    if (comp == INNO_COMP_BZIP2 ||
        (comp == INNO_COMP_LZMA1 && v->num == VER(4, 1, 5, 0)) ||
        (comp == INNO_COMP_ZLIB && v->num >= VER(4, 2, 6, 0))) {
        if (!ic_pstr_skip(c)) return false;
    }
    if (encryption_used) {
        if (!ic_pstr_skip(c)) return false;
    }
    return true;
}

static bool parse_primary_and_secondary(const smg_buf_t *prim, const smg_buf_t *sec,
                                        const inno_ver_t *ver, smg_inno_t *out) {
    inno_cur_t c = { .p = prim->data, .len = prim->len, .pos = 0, .v = *ver };
    const inno_ver_t *v = &c.v;

    /* --- 4.1 Header --- */
    if (v->num < VER(1, 3, 0, 0) && !ic_skip(&c, 4)) return false;
    if (!ic_pstr_decode(&c, false, &out->app_name)) return false;
    if (!ic_pstr_skip(&c)) return false; /* app_versioned_name */
    if (v->num >= VER(1, 3, 0, 0) && !ic_pstr_skip(&c)) return false; /* app_id */
    if (!ic_pstr_skip(&c)) return false; /* app_copyright */
    if (v->num >= VER(1, 3, 0, 0) && (!ic_pstr_skip(&c) || !ic_pstr_skip(&c))) return false;
    if (v->num >= VER(5, 1, 13, 0) && !ic_pstr_skip(&c)) return false;
    if (v->num >= VER(1, 3, 0, 0) && (!ic_pstr_skip(&c) || !ic_pstr_skip(&c) || !ic_pstr_skip(&c))) return false;
    if (!ic_pstr_skip(&c) || !ic_pstr_skip(&c)) return false; /* default_dir, default_group */
    if (v->num < VER(3, 0, 0, 0) && !ic_pstr_skip(&c)) return false;
    if (!ic_pstr_decode(&c, false, &out->base_filename)) return false;
    if (v->num >= VER(1, 3, 0, 0) && v->num < VER(5, 2, 5, 0)) {
        if (!ic_pstr_skip(&c) || !ic_pstr_skip(&c) || !ic_pstr_skip(&c)) return false;
    }
    if (v->num >= VER(1, 3, 3, 0) && !ic_pstr_skip(&c)) return false;
    if (v->num >= VER(1, 3, 6, 0) && (!ic_pstr_skip(&c) || !ic_pstr_skip(&c))) return false;
    if (v->num >= VER(1, 3, 14, 0) && !ic_pstr_skip(&c)) return false;
    if (v->num >= VER(3, 0, 0, 0) && (!ic_pstr_skip(&c) || !ic_pstr_skip(&c))) return false;
    if ((v->num >= VER(4, 0, 0, 0) || (v->isx && v->num >= VER(3, 0, 6, 1))) && !ic_pstr_skip(&c)) return false;

    const uint8_t *code_ptr = NULL;
    uint32_t code_len = 0;
    if ((v->num >= VER(4, 0, 0, 0) && v->num < VER(5, 2, 5, 0)) || (v->isx && v->num >= VER(1, 3, 24, 0))) {
        if (!ic_pstr_raw(&c, &code_ptr, &code_len)) return false;
    }
    if (v->num >= VER(4, 2, 4, 0)) {
        if (!ic_pstr_skip(&c) || !ic_pstr_skip(&c) || !ic_pstr_skip(&c) || !ic_pstr_skip(&c)) return false;
    }
    if (v->num >= VER(5, 3, 8, 0) && !ic_pstr_skip(&c)) return false;
    if (v->num >= VER(5, 3, 10, 0) && !ic_pstr_skip(&c)) return false;
    if (v->num >= VER(5, 5, 0, 0) && !ic_pstr_skip(&c)) return false;
    if (v->num >= VER(5, 5, 6, 0) && !ic_pstr_skip(&c)) return false;
    if (v->num >= VER(5, 6, 1, 0) && (!ic_pstr_skip(&c) || !ic_pstr_skip(&c))) return false;
    if (v->num >= VER(6, 3, 0, 0) && (!ic_pstr_skip(&c) || !ic_pstr_skip(&c))) return false;
    if (v->num >= VER(6, 4, 2, 0) && !ic_pstr_skip(&c)) return false;
    if (v->num >= VER(6, 5, 0, 0) && !ic_pstr_skip(&c)) return false;
    if (v->num >= VER(6, 7, 0, 0)) {
        for (int i = 0; i < 5; i++) if (!ic_pstr_skip(&c)) return false;
    }
    if (v->num >= VER(5, 2, 5, 0)) {
        if (!ic_pstr_skip(&c) || !ic_pstr_skip(&c) || !ic_pstr_skip(&c)) return false;
    }
    if (v->num >= VER(5, 2, 1, 0) && v->num < VER(5, 3, 10, 0) && !ic_pstr_skip(&c)) return false;
    if (v->num >= VER(5, 2, 5, 0)) {
        if (!ic_pstr_raw(&c, &code_ptr, &code_len)) return false;
    }
    if (code_len > 0) {
        out->compiled_code = malloc(code_len);
        if (!out->compiled_code) return false;
        memcpy(out->compiled_code, code_ptr, code_len);
        out->compiled_code_len = code_len;
    }
    if (v->num >= VER(2, 0, 6, 0) && !v->unicode && !ic_skip(&c, 32)) return false;

    /* EntryCounts */
    uint32_t cnt_lang = 0, cnt_msg = 0, cnt_perm = 0, cnt_type = 0, cnt_comp = 0;
    uint32_t cnt_task = 0, cnt_dir = 0, cnt_sig = 0;
    uint32_t cnt_file = 0, cnt_loc = 0, cnt_icon = 0, cnt_ini = 0, cnt_reg = 0;
    uint32_t cnt_del = 0, cnt_udel = 0, cnt_run = 0, cnt_urun = 0;

    if (v->num >= VER(4, 0, 0, 0)) { if (!ic_u32(&c, &cnt_lang)) return false; }
    else if (v->num >= VER(2, 0, 1, 0)) cnt_lang = 1;
    if (v->num >= VER(4, 2, 1, 0) && !ic_u32(&c, &cnt_msg)) return false;
    if (v->num >= VER(4, 1, 0, 0) && !ic_u32(&c, &cnt_perm)) return false;
    if (v->num >= VER(2, 0, 0, 0) || v->isx) {
        if (!ic_u32(&c, &cnt_type) || !ic_u32(&c, &cnt_comp)) return false;
    }
    if ((v->num >= VER(2, 0, 0, 0) || (v->isx && v->num >= VER(1, 3, 17, 0))) && !ic_u32(&c, &cnt_task)) return false;
    if (!ic_u32(&c, &cnt_dir)) return false;
    if (v->num >= VER(6, 5, 0, 0) && !ic_u32(&c, &cnt_sig)) return false;
    if (!ic_u32(&c, &cnt_file) || !ic_u32(&c, &cnt_loc) || !ic_u32(&c, &cnt_icon) ||
        !ic_u32(&c, &cnt_ini) || !ic_u32(&c, &cnt_reg) || !ic_u32(&c, &cnt_del) ||
        !ic_u32(&c, &cnt_udel) || !ic_u32(&c, &cnt_run) || !ic_u32(&c, &cnt_urun)) {
        return false;
    }

    if (v->num >= VER(7, 0, 0, 3) && !ic_skip(&c, 4)) return false;
    uint32_t lic_sz = 0, ib_sz = 0, ia_sz = 0;
    if (v->num < VER(1, 3, 0, 0)) {
        if (!ic_u32(&c, &lic_sz) || !ic_u32(&c, &ib_sz) || !ic_u32(&c, &ia_sz)) return false;
    }
    if (!ic_skip_win_ver_range(&c)) return false;
    if (v->num < VER(6, 4, 0, 1) && !ic_skip(&c, 4)) return false;
    if (v->num >= VER(1, 3, 3, 0) && v->num < VER(6, 4, 0, 1) && !ic_skip(&c, 4)) return false;

    /* WizardSettings */
    if (v->num < VER(5, 5, 7, 0) && !ic_skip(&c, 4)) return false;
    if (((v->num >= VER(2, 0, 0, 0) && v->num < VER(5, 0, 4, 0)) || v->isx) && !ic_skip(&c, 4)) return false;
    if (v->num >= VER(6, 0, 0, 0) && v->num < VER(6, 6, 0, 0) && !ic_skip(&c, 1)) return false;
    if (v->num >= VER(6, 0, 0, 0) && !ic_skip(&c, 8)) return false;
    if (v->num >= VER(6, 6, 0, 0) && !ic_skip(&c, 1)) return false;
    if (v->num >= VER(5, 5, 7, 0) && !ic_skip(&c, 1)) return false;

    /* Password / Encryption */
    if (v->num >= VER(6, 4, 0, 0) && v->num < VER(6, 5, 0, 0)) {
        if (!ic_skip(&c, 48)) return false;
    } else if (v->num < VER(6, 4, 0, 0)) {
        size_t hlen = (v->num >= VER(5, 3, 9, 0)) ? 20 : ((v->num >= VER(4, 2, 0, 0)) ? 16 : 4);
        if (!ic_skip(&c, hlen)) return false;
        if (v->num >= VER(4, 2, 2, 0) && !ic_skip(&c, 8)) return false;
    }

    if (v->num >= VER(6, 5, 2, 0)) {
        if (!ic_skip(&c, 8)) return false;
        if (v->num >= VER(6, 7, 0, 0) && !ic_skip(&c, 4)) return false;
    }
    if (v->num >= VER(6, 6, 0, 0)) {
        if (!ic_skip(&c, 8)) return false;
        if (v->num >= VER(6, 7, 0, 0) && !ic_skip(&c, 4)) return false;
    }
    if (v->num >= VER(6, 6, 1, 0)) {
        if (!ic_skip(&c, 1)) return false;
        if (v->num >= VER(6, 7, 0, 0) && !ic_skip(&c, 2)) return false;
    }

    out->slices_per_disk = 1;
    if (v->num >= VER(4, 0, 0, 0)) {
        if (!ic_skip(&c, 8) || !ic_u32(&c, &out->slices_per_disk)) return false;
        if (out->slices_per_disk == 0 || out->slices_per_disk > 26) return false;
    } else {
        if (!ic_skip(&c, 4)) return false;
    }

    if (((v->num >= VER(2, 0, 0, 0) && v->num < VER(5, 0, 0, 0)) || (v->isx && v->num >= VER(1, 3, 4, 0))) && !ic_skip(&c, 1)) return false;
    if (v->num >= VER(1, 3, 0, 0) && !ic_skip(&c, 1)) return false;
    if (v->num < VER(5, 0, 0, 0) && (v->num >= VER(2, 0, 0, 0) || (v->isx && v->num >= VER(1, 3, 13, 0))) && !ic_skip(&c, 1)) return false;
    if (v->num >= VER(1, 3, 6, 0) && !ic_skip(&c, 1)) return false;
    if (v->isx && v->num >= VER(2, 0, 10, 0) && v->num < VER(3, 0, 0, 0) && !ic_skip(&c, 4)) return false;
    if (v->num >= VER(3, 0, 0, 0) && v->num < VER(3, 0, 3, 0) && !ic_skip(&c, 1)) return false;
    if ((v->num >= VER(3, 0, 4, 0) || (v->isx && v->num >= VER(3, 0, 3, 0))) && !ic_skip(&c, 1)) return false;
    if (v->num >= VER(5, 7, 0, 0) && !ic_skip(&c, 1)) return false;
    if (v->num >= VER(4, 0, 10, 0) && !ic_skip(&c, 2)) return false;

    smg_inno_comp_t comp = INNO_COMP_ZLIB;
    if (v->num >= VER(4, 2, 6, 0)) {
        uint8_t cm = 0; if (!ic_u8(&c, &cm) || cm > 4) return false;
        comp = (smg_inno_comp_t)cm;
    } else if (v->num == VER(4, 2, 5, 0)) {
        uint8_t cm = 0; if (!ic_u8(&c, &cm) || cm > 2) return false;
        comp = (cm == 0) ? INNO_COMP_STORED : (cm == 1 ? INNO_COMP_BZIP2 : INNO_COMP_LZMA1);
    } else if (v->num >= VER(4, 1, 5, 0)) {
        uint8_t cm = 0; if (!ic_u8(&c, &cm) || cm > 1) return false;
        comp = (cm == 0) ? INNO_COMP_ZLIB : INNO_COMP_BZIP2;
    }
    if (v->num >= VER(5, 1, 0, 0) && v->num < VER(6, 3, 0, 0) && !ic_skip(&c, 2)) return false;
    if (v->num >= VER(5, 2, 1, 0) && v->num < VER(5, 3, 10, 0) && !ic_skip(&c, 8)) return false;
    if (v->num >= VER(5, 3, 3, 0) && !ic_skip(&c, 2)) return false;
    if (v->num >= VER(5, 5, 0, 0)) { if (!ic_skip(&c, 8)) return false; }
    else if (v->num >= VER(5, 3, 6, 0)) { if (!ic_skip(&c, 4)) return false; }
    if (ver_is_blackbox(v) && !ic_skip(&c, 1)) return false;

    /* HeaderFlags */
    flag_rd_t hf;
    fr_init(&hf, &c);
    bool bzip_flag = false;
    bool enc_flag = false;
    fr_skip_bits(&hf, 1); /* DISABLE_STARTUP_PROMPT */
    if (v->num < VER(5, 3, 10, 0)) fr_skip_bits(&hf, 1);
    fr_skip_bits(&hf, 1); /* CREATE_APP_DIR */
    if (v->num < VER(5, 3, 3, 0)) fr_skip_bits(&hf, 1);
    if (v->num < VER(1, 3, 6, 0)) fr_skip_bits(&hf, 1);
    if (v->num < VER(5, 3, 3, 0)) fr_skip_bits(&hf, 1);
    fr_skip_bits(&hf, 1); /* ALLOW_NO_ICONS */
    if (!(v->num >= VER(3, 0, 0, 0) && v->num < VER(3, 0, 3, 0))) fr_skip_bits(&hf, 1);
    if (v->num < VER(1, 3, 3, 0)) fr_skip_bits(&hf, 1);
    fr_skip_bits(&hf, 1); /* ALWAYS_USE_PERSONAL_GROUP */
    if (v->num < VER(6, 4, 0, 1)) fr_skip_bits(&hf, 4);
    fr_skip_bits(&hf, 1); /* ENABLED_DIR_DOESNT_EXIST_WARNING */
    if (v->num < VER(4, 1, 2, 0)) fr_skip_bits(&hf, 1);
    fr_skip_bits(&hf, 1); /* PASSWORD */
    if (v->num >= VER(1, 2, 6, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(1, 2, 14, 0)) fr_skip_bits(&hf, 1);
    if (v->num < VER(3, 0, 4, 0)) fr_skip_bits(&hf, 1);
    if (v->num < VER(3, 0, 0, 0)) fr_skip_bits(&hf, 1);
    if (v->num < VER(1, 3, 6, 0)) fr_skip_bits(&hf, 1);
    if (v->num < VER(5, 6, 1, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(1, 3, 0, 0) && v->num < VER(5, 3, 8, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(1, 3, 1, 0) && v->num < VER(6, 7, 0, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(1, 3, 3, 0) && v->num < VER(6, 4, 0, 1)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(1, 3, 10, 0) && v->num < VER(6, 7, 0, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(1, 3, 20, 0)) fr_skip_bits(&hf, 1);
    if ((v->num >= VER(2, 0, 0, 0) || (v->isx && v->num >= VER(1, 3, 10, 0))) && v->num < VER(6, 7, 0, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(2, 0, 0, 0)) fr_skip_bits(&hf, 4);
    if (v->num >= VER(2, 0, 0, 0) && v->num < VER(6, 7, 0, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(2, 0, 0, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(2, 0, 7, 0)) fr_skip_bits(&hf, 2);
    if (v->num >= VER(2, 0, 17, 0) && v->num < VER(4, 1, 5, 0)) bzip_flag = fr_bit(&hf);
    if (v->num >= VER(2, 0, 18, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(3, 0, 0, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(3, 0, 0, 0) && v->num < VER(6, 7, 0, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(3, 0, 1, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(3, 0, 3, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(4, 0, 0, 0) || (v->isx && v->num >= VER(3, 0, 3, 0))) fr_skip_bits(&hf, 1);
    if (v->num >= VER(4, 0, 1, 0) && v->num < VER(4, 0, 10, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(4, 0, 9, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(4, 1, 3, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(4, 1, 8, 0)) fr_skip_bits(&hf, 2);
    if (v->num >= VER(4, 2, 2, 0) && v->num < VER(6, 5, 0, 0)) enc_flag = fr_bit(&hf);
    if (v->num >= VER(5, 0, 4, 0) && v->num < VER(5, 6, 1, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(5, 1, 7, 0) && !v->unicode) fr_skip_bits(&hf, 1);
    if (v->num >= VER(5, 1, 13, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(5, 2, 1, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(5, 3, 8, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(5, 3, 9, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(5, 5, 0, 0)) fr_skip_bits(&hf, 3);
    if (v->num >= VER(5, 5, 7, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(6, 0, 0, 0)) fr_skip_bits(&hf, 2);
    if (v->num >= VER(6, 0, 0, 0) && v->num < VER(6, 6, 0, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(6, 3, 0, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(6, 6, 0, 0)) fr_skip_bits(&hf, 3);
    if (v->num >= VER(6, 6, 0, 0) && v->num < VER(6, 7, 0, 0)) fr_skip_bits(&hf, 1);
    if (v->num >= VER(6, 7, 0, 0)) fr_skip_bits(&hf, 2);
    if (!fr_finish(&hf, (v->num >= VER(6, 7, 0, 0)) ? 8 : 0)) return false;

    if (v->num < VER(4, 1, 5, 0)) comp = bzip_flag ? INNO_COMP_BZIP2 : INNO_COMP_ZLIB;
    out->header_compression = comp;
    if (v->num < VER(1, 3, 0, 0)) {
        if (!ic_skip(&c, lic_sz) || !ic_skip(&c, ib_sz) || !ic_skip(&c, ia_sz)) return false;
    }

    out->language_count = cnt_lang;
    out->task_count = cnt_task;
    out->directory_count = cnt_dir;
    out->ini_count = cnt_ini;
    out->delete_count = cnt_del;

    /* --- 4.2 Languages --- */
    for (uint32_t i = 0; i < cnt_lang; i++) {
        if (v->num >= VER(4, 0, 0, 0) && !ic_pstr_skip(&c)) return false;
        if (!ic_pstr_skip(&c)) return false;
        if (v->num == VER(5, 5, 7, 1) && !ic_pstr_skip(&c)) return false;
        if (!ic_pstr_skip(&c)) return false;
        if (v->num < VER(6, 6, 0, 0) && !ic_pstr_skip(&c)) return false;
        if (!ic_pstr_skip(&c)) return false;
        if (v->num < VER(6, 6, 0, 0) && !ic_pstr_skip(&c)) return false;
        if (v->num >= VER(4, 0, 0, 0) && !ic_pstr_skip(&c)) return false;
        if (v->num >= VER(4, 0, 1, 0) && (!ic_pstr_skip(&c) || !ic_pstr_skip(&c) || !ic_pstr_skip(&c))) return false;
        if (!ic_skip(&c, (v->num >= VER(6, 6, 0, 0)) ? 2 : 4)) return false;
        if (v->num >= VER(4, 2, 2, 0)) {
            if (!v->unicode || v->num < VER(5, 3, 0, 0)) {
                if (!ic_skip(&c, 4)) return false;
            }
        }
        if (!ic_skip(&c, 4)) return false; /* dialog_font_size */
        if (v->num < VER(4, 1, 0, 0) && !ic_skip(&c, 4)) return false;
        if (!ic_skip(&c, (v->num >= VER(6, 6, 0, 0)) ? 8 : 4)) return false;
        if (!ic_skip(&c, 4)) return false; /* welcome_font_size */
        if (v->num < VER(6, 6, 0, 0) && !ic_skip(&c, 4)) return false;
        if (v->num == VER(5, 5, 7, 1) && !ic_skip(&c, 4)) return false;
        if (v->num >= VER(5, 2, 3, 0) && !ic_skip(&c, 1)) return false;
    }

    if (v->num < VER(4, 0, 0, 0)) {
        if (!read_wizard(&c, comp, enc_flag, out)) return false;
    }

    /* --- 4.3 Messages --- */
    for (uint32_t i = 0; i < cnt_msg; i++) {
        if (!ic_pstr_skip(&c) || !ic_pstr_skip(&c) || !ic_skip(&c, 4)) return false;
    }

    /* --- 4.4 Permissions --- */
    for (uint32_t i = 0; i < cnt_perm; i++) {
        if (!ic_pstr_skip(&c)) return false;
    }

    /* --- 4.5 Types --- */
    for (uint32_t i = 0; i < cnt_type; i++) {
        if (!ic_pstr_skip(&c) || !ic_pstr_skip(&c)) return false;
        if (v->num >= VER(4, 0, 1, 0) && !ic_pstr_skip(&c)) return false;
        if ((v->num >= VER(4, 0, 0, 0) || (v->isx && v->num >= VER(1, 3, 24, 0))) && !ic_pstr_skip(&c)) return false;
        if (!ic_skip_win_ver_range(&c) || !ic_skip(&c, 1)) return false;
        if (v->num >= VER(4, 0, 3, 0) && !ic_skip(&c, 1)) return false;
        if (!ic_skip(&c, (v->num >= VER(4, 0, 0, 0)) ? 8 : 4)) return false;
    }

    /* --- 4.6 Components --- */
    if (cnt_comp > 0) {
        out->components = calloc(cnt_comp, sizeof(smg_inno_comp_entry_t));
        if (!out->components) return false;
        out->component_count = cnt_comp;
    }
    for (uint32_t i = 0; i < cnt_comp; i++) {
        smg_inno_comp_entry_t *e = &out->components[i];
        if (!ic_pstr_decode(&c, false, &e->name) ||
            !ic_pstr_decode(&c, false, &e->description) ||
            !ic_pstr_decode(&c, false, &e->types)) return false;
        if (v->num >= VER(4, 0, 1, 0) && !ic_pstr_decode(&c, false, &e->languages)) return false;
        if ((v->num >= VER(4, 0, 0, 0) || (v->isx && v->num >= VER(1, 3, 24, 0))) && !ic_pstr_skip(&c)) return false;
        if (!ic_skip(&c, (v->num >= VER(4, 0, 0, 0)) ? 8 : 4)) return false;
        if (v->num >= VER(6, 7, 0, 0)) { if (!ic_skip(&c, 1)) return false; }
        else if (v->num >= VER(4, 0, 0, 0) || (v->isx && v->num >= VER(3, 0, 3, 0))) { if (!ic_skip(&c, 4)) return false; }
        if ((v->num >= VER(4, 0, 0, 0) || (v->isx && v->num >= VER(3, 0, 4, 0))) && !ic_skip(&c, 1)) return false;
        if (!ic_skip_win_ver_range(&c) || !ic_u8(&c, &e->flags)) return false;
        if (v->num >= VER(4, 0, 0, 0)) { if (!ic_skip(&c, 8)) return false; }
        else if (v->num >= VER(2, 0, 0, 0) || (v->isx && v->num >= VER(1, 3, 24, 0))) { if (!ic_skip(&c, 4)) return false; }
    }

    /* --- 4.7 Tasks --- */
    for (uint32_t i = 0; i < cnt_task; i++) {
        if (!ic_pstr_skip(&c) || !ic_pstr_skip(&c) || !ic_pstr_skip(&c) || !ic_pstr_skip(&c)) return false;
        if (v->num >= VER(4, 0, 1, 0) && !ic_pstr_skip(&c)) return false;
        if ((v->num >= VER(4, 0, 0, 0) || (v->isx && v->num >= VER(1, 3, 24, 0))) && !ic_pstr_skip(&c)) return false;
        if (v->num >= VER(6, 7, 0, 0)) { if (!ic_skip(&c, 1)) return false; }
        else if (v->num >= VER(4, 0, 0, 0) || (v->isx && v->num >= VER(3, 0, 3, 0))) { if (!ic_skip(&c, 4)) return false; }
        if ((v->num >= VER(4, 0, 0, 0) || (v->isx && v->num >= VER(3, 0, 4, 0))) && !ic_skip(&c, 1)) return false;
        if (!ic_skip_win_ver_range(&c) || !ic_skip(&c, 1)) return false;
    }

    /* --- 4.8 Directories --- */
    for (uint32_t i = 0; i < cnt_dir; i++) {
        if (v->num < VER(1, 3, 0, 0) && !ic_skip(&c, 4)) return false;
        if (!ic_pstr_skip(&c) || !ic_skip_condition(&c)) return false;
        if (v->num >= VER(4, 0, 11, 0) && v->num < VER(4, 1, 0, 0) && !ic_pstr_skip(&c)) return false;
        if (v->num >= VER(2, 0, 11, 0) && !ic_skip(&c, 4)) return false;
        if (!ic_skip_win_ver_range(&c)) return false;
        if (v->num >= VER(4, 1, 0, 0) && !ic_skip(&c, 2)) return false;
        if (!ic_skip(&c, 1)) return false;
    }

    /* --- 4.9 ISSigKeys --- */
    for (uint32_t i = 0; i < cnt_sig; i++) {
        if (!ic_pstr_skip(&c) || !ic_pstr_skip(&c) || !ic_pstr_skip(&c)) return false;
    }

    /* --- 4.10 Files --- */
    if (cnt_file > 0) {
        out->files = calloc(cnt_file, sizeof(smg_inno_file_t));
        if (!out->files) return false;
        out->file_count = cnt_file;
    }
    for (uint32_t i = 0; i < cnt_file; i++) {
        smg_inno_file_t *f = &out->files[i];
        f->permission = -1;
        if (v->num < VER(1, 3, 0, 0) && !ic_skip(&c, 4)) return false;
        if (!ic_pstr_decode(&c, false, &f->source) ||
            !ic_pstr_decode(&c, false, &f->destination) ||
            !ic_pstr_decode(&c, false, &f->install_font_name)) return false;
        if (v->num >= VER(5, 2, 5, 0) && !ic_pstr_skip(&c)) return false;
        if (!ic_skip_condition(&c)) return false;
        if (v->num >= VER(6, 5, 0, 0)) {
            for (int k = 0; k < 5; k++) if (!ic_pstr_skip(&c)) return false;
            /* FileVerification */
            if (!ic_pstr_skip(&c) || !ic_skip(&c, 33)) return false;
        }
        if (!ic_skip_win_ver_range(&c)) return false;
        if (!ic_u32(&c, &f->location)) return false;
        if (!ic_skip(&c, 4)) return false; /* attributes */
        if (!ic_skip(&c, (v->num >= VER(4, 0, 0, 0)) ? 8 : 4)) return false;
        if (v->num < VER(3, 0, 5, 0) && !ic_skip(&c, 1)) return false;
        if (v->num >= VER(4, 1, 0, 0)) {
            uint16_t perm = 0;
            if (!ic_u16(&c, &perm)) return false;
            f->permission = (int16_t)perm;
        }
        if (v->num >= VER(7, 0, 0, 3) && !ic_skip(&c, 1)) return false;

        flag_rd_t ff;
        fr_init(&ff, &c);
        fr_skip_bits(&ff, 3);
        if (fr_bit(&ff)) f->flags |= SMG_INNO_FILE_DELETE_AFTER_INSTALL;
        if (fr_bit(&ff)) f->flags |= SMG_INNO_FILE_REGISTER_SERVER;
        if (fr_bit(&ff)) f->flags |= SMG_INNO_FILE_REGISTER_TYPE_LIB;
        fr_skip_bits(&ff, 1); /* SHARED_FILE */
        if (v->num < VER(2, 0, 0, 0) && !v->isx) fr_skip_bits(&ff, 1);
        fr_skip_bits(&ff, 2);
        if (v->num >= VER(1, 2, 5, 0)) fr_skip_bits(&ff, 1);
        if (v->num >= VER(1, 2, 6, 0)) fr_skip_bits(&ff, 1);
        if (v->num >= VER(1, 3, 21, 0)) fr_skip_bits(&ff, 2);
        if (v->num >= VER(1, 3, 25, 0) && fr_bit(&ff)) f->flags |= SMG_INNO_FILE_ONLY_IF_DEST_FILE_EXISTS;
        if (v->num >= VER(2, 0, 5, 0)) fr_skip_bits(&ff, 1);
        if (v->num >= VER(3, 0, 1, 0)) fr_skip_bits(&ff, 1);
        if (v->num >= VER(3, 0, 5, 0)) fr_skip_bits(&ff, 3);
        if ((v->num >= VER(4, 0, 0, 0) || (v->isx && v->num >= VER(3, 0, 6, 0))) && fr_bit(&ff)) {
            f->flags |= SMG_INNO_FILE_DONT_COPY;
        }
        if (v->num >= VER(4, 0, 5, 0)) fr_skip_bits(&ff, 1);
        if (v->num >= VER(4, 1, 8, 0)) fr_skip_bits(&ff, 1);
        if (v->num >= VER(4, 2, 1, 0)) fr_skip_bits(&ff, 1);
        if (v->num >= VER(4, 2, 5, 0)) fr_skip_bits(&ff, 1);
        if (v->num >= VER(5, 0, 3, 0)) fr_skip_bits(&ff, 1);
        if (v->num >= VER(5, 1, 0, 0)) fr_skip_bits(&ff, 1);
        if (v->num >= VER(5, 1, 2, 0) && v->num < VER(7, 0, 0, 3)) fr_skip_bits(&ff, 2);
        if (v->num >= VER(5, 2, 0, 0)) fr_skip_bits(&ff, 3);
        if (v->num >= VER(5, 2, 5, 0) && fr_bit(&ff)) f->flags |= SMG_INNO_FILE_GAC_INSTALL;
        if (v->num >= VER(6, 5, 0, 0)) {
            if (fr_bit(&ff)) f->flags |= SMG_INNO_FILE_DOWNLOAD;
            if (fr_bit(&ff)) f->flags |= SMG_INNO_FILE_EXTRACT_ARCHIVE;
        }
        if (!fr_finish(&ff, (v->num >= VER(6, 7, 0, 0)) ? 8 : 0)) return false;
        if (!ic_u8(&c, &f->file_type)) return false;
    }

    /* --- 4.11 Icons --- */
    for (uint32_t i = 0; i < cnt_icon; i++) {
        if (v->num < VER(1, 3, 0, 0) && !ic_skip(&c, 4)) return false;
        for (int k = 0; k < 6; k++) if (!ic_pstr_skip(&c)) return false;
        if (!ic_skip_condition(&c)) return false;
        if (v->num >= VER(5, 3, 5, 0) && !ic_pstr_skip(&c)) return false;
        if (v->num >= VER(6, 1, 0, 0) && !ic_skip(&c, 16)) return false;
        if (!ic_skip_win_ver_range(&c) || !ic_skip(&c, 4)) return false;
        if (v->num >= VER(1, 3, 24, 0) && !ic_skip(&c, 4)) return false;
        if (v->num >= VER(1, 3, 15, 0) && !ic_skip(&c, 1)) return false;
        if (v->num >= VER(2, 0, 7, 0) && !ic_skip(&c, 2)) return false;
        if (!ic_skip(&c, 1)) return false;
    }

    /* --- 4.12 Ini --- */
    for (uint32_t i = 0; i < cnt_ini; i++) {
        if (v->num < VER(1, 3, 0, 0) && !ic_skip(&c, 4)) return false;
        for (int k = 0; k < 4; k++) if (!ic_pstr_skip(&c)) return false;
        if (!ic_skip_condition(&c) || !ic_skip_win_ver_range(&c) || !ic_skip(&c, 1)) return false;
    }

    /* --- 4.13 Registry --- */
    if (cnt_reg > 0) {
        out->registry = calloc(cnt_reg, sizeof(smg_inno_reg_t));
        if (!out->registry) return false;
        out->registry_count = cnt_reg;
    }
    for (uint32_t i = 0; i < cnt_reg; i++) {
        smg_inno_reg_t *r = &out->registry[i];
        if (v->num < VER(1, 3, 0, 0) && !ic_skip(&c, 4)) return false;
        if (!ic_pstr_decode(&c, false, &r->key) ||
            !ic_pstr_decode(&c, false, &r->name) ||
            !ic_pstr_decode(&c, false, &r->value)) return false;
        if (!ic_skip_condition(&c)) return false;
        if (v->num >= VER(4, 0, 11, 0) && v->num < VER(4, 1, 0, 0) && !ic_pstr_skip(&c)) return false;
        if (!ic_skip_win_ver_range(&c)) return false;
        uint32_t root = 0;
        if (!ic_u32(&c, &root)) return false;
        r->root = reg_root_name(root);
        if (v->num >= VER(4, 1, 0, 0) && !ic_skip(&c, 2)) return false;
        if (!ic_skip(&c, 1)) return false; /* value_type */
        if (v->num >= VER(7, 0, 0, 3) && !ic_skip(&c, 1)) return false;
        flag_rd_t rf;
        fr_init(&rf, &c);
        fr_skip_bits(&rf, 5);
        if (v->num >= VER(1, 2, 6, 0)) fr_skip_bits(&rf, 1);
        if (v->num >= VER(1, 3, 9, 0)) fr_skip_bits(&rf, 2);
        if (v->num >= VER(1, 3, 12, 0)) fr_skip_bits(&rf, 1);
        if (v->num >= VER(1, 3, 16, 0)) fr_skip_bits(&rf, 1);
        if (v->num >= VER(5, 1, 0, 0) && v->num < VER(7, 0, 0, 3)) fr_skip_bits(&rf, 2);
        if (!fr_finish(&rf, 0)) return false;
    }

    /* --- 4.14 Delete & UninstallDelete --- */
    for (uint32_t i = 0; i < cnt_del + cnt_udel; i++) {
        if (v->num < VER(1, 3, 0, 0) && !ic_skip(&c, 4)) return false;
        if (!ic_pstr_skip(&c) || !ic_skip_condition(&c) || !ic_skip_win_ver_range(&c) || !ic_skip(&c, 1)) return false;
    }

    /* --- 4.15 Run & UninstallRun --- */
    for (int pass = 0; pass < 2; pass++) {
        uint32_t cnt = (pass == 0) ? cnt_run : cnt_urun;
        smg_inno_run_t *arr = cnt ? calloc(cnt, sizeof(smg_inno_run_t)) : NULL;
        if (cnt && !arr) return false;
        if (pass == 0) { out->run_entries = arr; out->run_count = cnt; }
        else           { out->uninstall_run_entries = arr; out->uninstall_run_count = cnt; }

        for (uint32_t i = 0; i < cnt; i++) {
            if (v->num < VER(1, 3, 0, 0) && !ic_skip(&c, 4)) return false;
            if (!ic_pstr_decode(&c, false, &arr[i].name) ||
                !ic_pstr_decode(&c, false, &arr[i].parameters) ||
                !ic_pstr_skip(&c)) return false; /* working_dir */
            if (v->num >= VER(1, 3, 9, 0) && !ic_pstr_skip(&c)) return false;
            if (v->num >= VER(2, 0, 2, 0) && !ic_pstr_skip(&c)) return false;
            if (v->num >= VER(5, 1, 13, 0) && !ic_pstr_skip(&c)) return false;
            if ((v->num >= VER(2, 0, 0, 0) || v->isx) && !ic_pstr_skip(&c)) return false;
            if (!ic_skip_condition(&c)) return false;
            if (v->num >= VER(7, 0, 0, 1) && !ic_pstr_skip(&c)) return false;
            if (!ic_skip_win_ver_range(&c)) return false;
            if (v->num >= VER(1, 3, 24, 0) && !ic_skip(&c, 4)) return false;
            if (!ic_skip(&c, 1)) return false; /* wait_condition */
            if (v->num >= VER(7, 0, 0, 3) && !ic_skip(&c, 1)) return false;

            flag_rd_t rf;
            fr_init(&rf, &c);
            if (v->num >= VER(1, 2, 3, 0) && fr_bit(&rf)) arr[i].flags |= SMG_INNO_RUN_SHELL_EXECUTE;
            if (v->num >= VER(1, 3, 9, 0) || (v->isx && v->num >= VER(1, 3, 8, 0))) fr_skip_bits(&rf, 1);
            if (v->num >= VER(2, 0, 0, 0)) {
                if (fr_bit(&rf)) arr[i].flags |= SMG_INNO_RUN_POST_INSTALL;
                if (fr_bit(&rf)) arr[i].flags |= SMG_INNO_RUN_UNCHECKED;
                if (fr_bit(&rf)) arr[i].flags |= SMG_INNO_RUN_SKIP_IF_SILENT;
                fr_skip_bits(&rf, 1); /* SKIP_IF_NOT_SILENT */
            }
            if (v->num >= VER(2, 0, 8, 0)) fr_skip_bits(&rf, 1);
            if (v->num >= VER(5, 1, 10, 0) && v->num < VER(7, 0, 0, 3)) fr_skip_bits(&rf, 2);
            if (v->num >= VER(5, 2, 0, 0)) fr_skip_bits(&rf, 1);
            if (v->num >= VER(6, 1, 0, 0)) fr_skip_bits(&rf, 1);
            if (v->num >= VER(6, 3, 0, 0)) fr_skip_bits(&rf, 1);
            if (!fr_finish(&rf, 0)) return false;
        }
    }

    if (v->num >= VER(4, 0, 0, 0)) {
        if (!read_wizard(&c, comp, enc_flag, out)) return false;
    }

    if (ic_rem(&c) != 0) return false;

    /* --- 4.17 Secondary stream: FileLocations --- */
    inno_cur_t sc = { .p = sec->data, .len = sec->len, .pos = 0, .v = *ver };
    if (cnt_loc > 0) {
        out->locations = calloc(cnt_loc, sizeof(smg_inno_loc_t));
        if (!out->locations) return false;
        out->location_count = cnt_loc;
    }
    for (uint32_t i = 0; i < cnt_loc; i++) {
        smg_inno_loc_t *loc = &out->locations[i];
        if (!ic_u32(&sc, &loc->first_slice) || !ic_u32(&sc, &loc->last_slice)) return false;
        if (v->num < VER(4, 0, 0, 0) && loc->first_slice >= 1 && loc->last_slice >= 1) {
            loc->first_slice--;
            loc->last_slice--;
        }
        if (v->num >= VER(6, 5, 2, 0)) {
            if (!ic_u64(&sc, &loc->start_offset)) return false;
        } else {
            uint32_t so = 0; if (!ic_u32(&sc, &so)) return false;
            loc->start_offset = so;
        }
        if (v->num >= VER(4, 0, 1, 0)) {
            if (!ic_u64(&sc, &loc->file_offset)) return false;
        }
        if (v->num >= VER(4, 0, 0, 0)) {
            if (!ic_u64(&sc, &loc->file_size) || !ic_u64(&sc, &loc->chunk_compressed_size)) return false;
        } else {
            uint32_t fs = 0, cs = 0;
            if (!ic_u32(&sc, &fs) || !ic_u32(&sc, &cs)) return false;
            loc->file_size = fs;
            loc->chunk_compressed_size = cs;
        }

        size_t csum_len = 4;
        if (v->num >= VER(6, 4, 0, 0))      { loc->csum_kind = INNO_CSUM_SHA256; csum_len = 32; }
        else if (v->num >= VER(5, 3, 9, 0)) { loc->csum_kind = INNO_CSUM_SHA1;   csum_len = 20; }
        else if (v->num >= VER(4, 2, 0, 0)) { loc->csum_kind = INNO_CSUM_MD5;    csum_len = 16; }
        else if (v->num >= VER(4, 0, 1, 0)) { loc->csum_kind = INNO_CSUM_CRC32;  csum_len = 4;  }
        else                                { loc->csum_kind = INNO_CSUM_ADLER32; csum_len = 4; }

        if (ic_rem(&sc) < csum_len) return false;
        memcpy(loc->checksum, sc.p + sc.pos, csum_len);
        sc.pos += csum_len;

        if (!ic_skip(&sc, v->bits16 ? 4 : 8)) return false; /* file_time */
        if (!ic_skip(&sc, 8)) return false; /* file_version ms/ls */

        flag_rd_t lf;
        fr_init(&lf, &sc);
        bool bzipped = false, call_opt = false, chunk_enc = false, chunk_comp = (v->num < VER(4, 2, 5, 0));
        fr_skip_bits(&lf, 1); /* VERSION_INFO_VALID */
        if (v->num < VER(6, 4, 3, 0)) fr_skip_bits(&lf, 1);
        if (v->num >= VER(2, 0, 17, 0) && v->num < VER(4, 0, 1, 0)) bzipped = fr_bit(&lf);
        if (v->num >= VER(4, 0, 10, 0)) fr_skip_bits(&lf, 1);
        if (v->num >= VER(4, 2, 0, 0) && v->num < VER(6, 4, 3, 0)) fr_skip_bits(&lf, 1);
        if (v->num >= VER(4, 1, 8, 0)) call_opt = fr_bit(&lf);
        if (v->num >= VER(4, 2, 0, 0) && v->num < VER(6, 4, 3, 0)) fr_skip_bits(&lf, 1);
        if (v->num >= VER(4, 2, 2, 0)) chunk_enc = fr_bit(&lf);
        if (v->num >= VER(4, 2, 5, 0)) chunk_comp = fr_bit(&lf);
        if (v->num >= VER(5, 1, 13, 0) && v->num < VER(6, 4, 3, 0)) fr_skip_bits(&lf, 1);
        if (v->num >= VER(5, 5, 7, 0) && v->num < VER(6, 3, 0, 0)) fr_skip_bits(&lf, 2);
        if (!fr_finish(&lf, 0)) return false;
        if (v->num >= VER(6, 3, 0, 0) && v->num < VER(6, 4, 3, 0) && !ic_skip(&sc, 1)) return false;

        loc->compression = bzipped ? INNO_COMP_BZIP2 : (chunk_comp ? comp : INNO_COMP_STORED);
        loc->encrypted = chunk_enc;
        if (call_opt) {
            loc->filter = (v->num < VER(5, 2, 0, 0)) ? INNO_FILT_4108
                        : ((v->num < VER(5, 3, 9, 0)) ? INNO_FILT_5200 : INNO_FILT_5309);
        } else {
            loc->filter = INNO_FILT_NONE;
        }
    }

    return ic_rem(&sc) == 0;
}

void smg_inno_free(smg_inno_t *inno) {
    if (!inno) return;
    free(inno->setup_path);
    free(inno->version_str);
    free(inno->app_name);
    free(inno->base_filename);
    free(inno->compiled_code);
    free(inno->wizard_image0);
    for (size_t i = 0; i < inno->component_count; i++) {
        free(inno->components[i].name);
        free(inno->components[i].description);
        free(inno->components[i].languages);
        free(inno->components[i].types);
    }
    free(inno->components);
    for (size_t i = 0; i < inno->file_count; i++) {
        free(inno->files[i].source);
        free(inno->files[i].destination);
        free(inno->files[i].install_font_name);
    }
    free(inno->files);
    for (size_t i = 0; i < inno->registry_count; i++) {
        free(inno->registry[i].key);
        free(inno->registry[i].name);
        free(inno->registry[i].value);
    }
    free(inno->registry);
    for (size_t i = 0; i < inno->run_count; i++) {
        free(inno->run_entries[i].name);
        free(inno->run_entries[i].parameters);
    }
    free(inno->run_entries);
    for (size_t i = 0; i < inno->uninstall_run_count; i++) {
        free(inno->uninstall_run_entries[i].name);
        free(inno->uninstall_run_entries[i].parameters);
    }
    free(inno->uninstall_run_entries);
    free(inno->locations);
    memset(inno, 0, sizeof(*inno));
}

smg_err_t smg_inno_open(const char *path, smg_inno_t *out) {
    memset(out, 0, sizeof(*out));
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return smg_err_io("abrir Inno", path, errno);

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return smg_err_new(44, "no es un archivo Inno Setup regular");
    }
    uint64_t file_size = st.st_size > 0 ? (uint64_t)st.st_size : 0;

    inno_loader_t loader;
    if (!find_setup_loader(fd, file_size, &loader) || loader.header_offset + 64 > file_size) {
        close(fd);
        return smg_err_new(44, "no se encontró la cabecera SetupLoader de Inno Setup");
    }

    uint8_t vraw[64];
    if (pread(fd, vraw, 64, (off_t)loader.header_offset) != 64) {
        close(fd);
        return smg_err_new(44, "no se pudo leer la firma de versión Inno");
    }
    inno_ver_t ver;
    if (!parse_version_sig(vraw, &ver) || ver.num > VER(7, 0, 255, 255)) {
        close(fd);
        return smg_err_new(44, "versión Inno Setup no reconocida o no soportada");
    }

    uint64_t stream_start = loader.header_offset + 64;
    if (ver.num >= VER(6, 5, 0, 0)) {
        if (stream_start + 53 > file_size) {
            close(fd);
            return smg_err_new(44, "cabecera EncryptionHeader Inno truncada");
        }
        uint8_t eh[53];
        if (pread(fd, eh, 53, (off_t)stream_start) != 53) {
            close(fd);
            return smg_err_new(44, "error leyendo EncryptionHeader Inno");
        }
        if (smg_crc32_oneshot(SMG_CRC_IEEE, eh + 4, 49) != smg_rd32_le(eh)) {
            close(fd);
            return smg_err_new(44, "CRC inválido en EncryptionHeader Inno");
        }
        if (eh[4] == 2) {
            close(fd);
            return smg_err_new(44, "instalador Inno Setup con cabecera cifrada");
        }
        stream_start += 53;
    }

    /* Candidate versions for ambiguous signatures */
    inno_ver_t candidates[4];
    size_t ncand = 1;
    candidates[0] = ver;
    if (ver.num == VER(5, 3, 10, 0)) {
        candidates[ncand] = ver; candidates[ncand].rev = 1; candidates[ncand].num = VER(5,3,10,1); ncand++;
    } else if (ver.num == VER(5, 4, 2, 0)) {
        candidates[ncand] = ver; candidates[ncand].rev = 1; candidates[ncand].num = VER(5,4,2,1); ncand++;
    } else if (ver.num == VER(5, 5, 0, 0)) {
        candidates[ncand] = ver; candidates[ncand].rev = 1; candidates[ncand].num = VER(5,5,0,1); ncand++;
    } else if (ver.num == VER(5, 5, 7, 0) || ver.num == VER(5, 5, 7, 1)) {
        const uint8_t alt[3][3] = { {5,5,8}, {5,5,9}, {5,6,0} };
        for (int k = 0; k < 3; k++) {
            candidates[ncand] = ver;
            candidates[ncand].maj = alt[k][0]; candidates[ncand].min = alt[k][1];
            candidates[ncand].pat = alt[k][2]; candidates[ncand].rev = 0;
            candidates[ncand].num = VER(alt[k][0], alt[k][1], alt[k][2], 0);
            ncand++;
        }
    } else if (ver.num == VER(4, 2, 3, 0)) {
        candidates[ncand] = ver; candidates[ncand].pat = 4; candidates[ncand].num = VER(4,2,4,0); ncand++;
    }

    smg_buf_t prim, sec;
    smg_buf_init(&prim);
    smg_buf_init(&sec);
    uint64_t off = stream_start;
    smg_err_t err = read_header_stream(fd, file_size, &off, &ver, &prim);
    if (smg_is_ok(err)) {
        err = read_header_stream(fd, file_size, &off, &ver, &sec);
    }
    close(fd);
    if (!smg_is_ok(err)) {
        smg_buf_free(&prim);
        smg_buf_free(&sec);
        return err;
    }

    bool parsed = false;
    for (size_t ci = 0; ci < ncand; ci++) {
        smg_inno_t tmp;
        memset(&tmp, 0, sizeof(tmp));
        tmp.setup_path = smg_strdup(path);
        tmp.data_offset = loader.data_offset;
        if (parse_primary_and_secondary(&prim, &sec, &candidates[ci], &tmp)) {
            tmp.version_str = format_version_str(&candidates[ci]);
            *out = tmp;
            parsed = true;
            break;
        }
        smg_inno_free(&tmp);
    }

    smg_buf_free(&prim);
    smg_buf_free(&sec);
    if (!parsed) {
        return smg_err_new(44, "estructura interna de Inno Setup no compatible");
    }
    return SMG_OK;
}

/* =========================================================================
 * Streaming DataChunkReader + AVX2 Instruction Filters + Checksum Verify
 * ========================================================================= */
typedef struct {
    const smg_inno_t *inno;
    int      fd;
    uint32_t cur_slice;
    uint64_t slice_end; /* file_size for embedded, slice_size for external */
    uint64_t slice_pos;
    uint64_t comp_rem;

    bool            active;
    uint32_t        chunk_first_slice;
    uint64_t        chunk_start_offset;
    uint64_t        chunk_comp_size;
    smg_inno_comp_t chunk_comp;
    uint64_t        decomp_pos;

    z_stream    zstrm;
    bool        z_init;
    lzma_stream lstrm;
    bool        l_init;
    uint8_t     in_buf[65536];
    size_t      in_pos;
    size_t      in_len;
} chunk_stream_t;

static void chunk_stream_reset_codec(chunk_stream_t *cs) {
    if (cs->z_init) { inflateEnd(&cs->zstrm); cs->z_init = false; }
    if (cs->l_init) { lzma_end(&cs->lstrm); cs->l_init = false; }
    cs->active = false;
    cs->in_pos = 0;
    cs->in_len = 0;
}

static void chunk_stream_close(chunk_stream_t *cs) {
    chunk_stream_reset_codec(cs);
    if (cs->fd >= 0) { close(cs->fd); cs->fd = -1; }
}

static smg_err_t open_slice_fd(chunk_stream_t *cs, uint32_t slice, uint64_t start_off) {
    if (cs->inno->data_offset != 0) {
        if (slice != 0) return smg_err_new(44, "slice externa inesperada en Inno embebido");
        if (cs->fd < 0) {
            cs->fd = open(cs->inno->setup_path, O_RDONLY | O_CLOEXEC);
            if (cs->fd < 0) return smg_err_io("abrir Inno", cs->inno->setup_path, errno);
            struct stat st;
            if (fstat(cs->fd, &st) != 0) return smg_err_io("medir Inno", cs->inno->setup_path, errno);
            cs->slice_end = (uint64_t)st.st_size;
        }
        cs->cur_slice = 0;
        cs->slice_pos = cs->inno->data_offset + start_off;
        return SMG_OK;
    }

    /* External slice .bin */
    if (cs->fd >= 0 && cs->cur_slice == slice) {
        cs->slice_pos = start_off;
        return SMG_OK;
    }
    if (cs->fd >= 0) { close(cs->fd); cs->fd = -1; }

    char *dir = smg_path_parent(cs->inno->setup_path);
    const char *base_name = smg_path_basename(cs->inno->setup_path);
    const char *dot = strrchr(base_name, '.');
    char *stem = dot ? smg_strndup(base_name, (size_t)(dot - base_name)) : smg_strdup(base_name);

    uint32_t spd = cs->inno->slices_per_disk ? cs->inno->slices_per_disk : 1;
    char *slice_name = (spd == 1)
        ? smg_asprintf("%s-%u.bin", stem, slice + 1)
        : smg_asprintf("%s-%u%c.bin", stem, slice / spd + 1, (char)('a' + (slice % spd)));
    char *slice_path = smg_path_join(dir ? dir : ".", slice_name);
    free(slice_name);
    free(stem);
    free(dir);

    int fd = open(slice_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        smg_err_t err = smg_err_io("abrir slice Inno", slice_path, errno);
        free(slice_path);
        return err;
    }
    uint8_t shdr[12];
    if (pread(fd, shdr, 12, 0) != 12 ||
        (memcmp(shdr, "idska32\x1a", 8) != 0 && memcmp(shdr, "idska16\x1a", 8) != 0)) {
        close(fd);
        smg_err_t err = smg_err_new(44, "slice Inno inválida: %s", slice_path);
        free(slice_path);
        return err;
    }
    free(slice_path);
    cs->fd = fd;
    cs->cur_slice = slice;
    cs->slice_end = smg_rd32_le(shdr + 8);
    cs->slice_pos = start_off;
    return SMG_OK;
}

static smg_err_t raw_slice_read(chunk_stream_t *cs, uint8_t *dst, size_t want, size_t *out_got) {
    *out_got = 0;
    if (cs->comp_rem == 0) return SMG_OK;
    if (want > cs->comp_rem) want = (size_t)cs->comp_rem;

    while (*out_got < want) {
        if (cs->slice_pos >= cs->slice_end) {
            if (cs->inno->data_offset != 0) break;
            smg_err_t err = open_slice_fd(cs, cs->cur_slice + 1, 12);
            if (!smg_is_ok(err)) return err;
        }
        uint64_t avail = cs->slice_end - cs->slice_pos;
        size_t take = want - *out_got;
        if ((uint64_t)take > avail) take = (size_t)avail;
        ssize_t r = pread(cs->fd, dst + *out_got, take, (off_t)cs->slice_pos);
        if (r < 0) {
            if (errno == EINTR) continue;
            return smg_err_io("leer chunk Inno", cs->inno->setup_path, errno);
        }
        if (r == 0) break;
        cs->slice_pos += (uint64_t)r;
        cs->comp_rem -= (uint64_t)r;
        *out_got += (size_t)r;
    }
    return SMG_OK;
}

static smg_err_t chunk_stream_open(chunk_stream_t *cs, const smg_inno_loc_t *loc) {
    if (loc->encrypted) return smg_err_new(44, "archivo Inno cifrado");
    if (cs->active &&
        cs->chunk_first_slice == loc->first_slice &&
        cs->chunk_start_offset == loc->start_offset &&
        cs->chunk_comp_size == loc->chunk_compressed_size &&
        cs->chunk_comp == loc->compression &&
        loc->file_offset >= cs->decomp_pos) {
        return SMG_OK;
    }

    chunk_stream_reset_codec(cs);
    smg_err_t err = open_slice_fd(cs, loc->first_slice, loc->start_offset);
    if (!smg_is_ok(err)) return err;

    /* Verify 4-byte chunk magic "zlb\x1a" */
    cs->comp_rem = 4;
    uint8_t magic[4];
    size_t got = 0;
    err = raw_slice_read(cs, magic, 4, &got);
    if (!smg_is_ok(err)) return err;
    if (got != 4 || memcmp(magic, "zlb\x1a", 4) != 0) {
        return smg_err_new(44, "firma de chunk Inno inválida");
    }

    cs->comp_rem = loc->chunk_compressed_size;
    cs->chunk_first_slice = loc->first_slice;
    cs->chunk_start_offset = loc->start_offset;
    cs->chunk_comp_size = loc->chunk_compressed_size;
    cs->chunk_comp = loc->compression;
    cs->decomp_pos = 0;

    if (loc->compression == INNO_COMP_ZLIB) {
        memset(&cs->zstrm, 0, sizeof(cs->zstrm));
        if (inflateInit(&cs->zstrm) != Z_OK) return smg_err_new(44, "error iniciando zlib Inno");
        cs->z_init = true;
    } else if (loc->compression == INNO_COMP_LZMA1) {
        uint8_t lhdr[5];
        err = raw_slice_read(cs, lhdr, 5, &got);
        if (!smg_is_ok(err)) return err;
        if (got != 5 || lhdr[0] >= 225) return smg_err_new(44, "cabecera LZMA1 de datos Inno inválida");
        lzma_options_lzma opt;
        lzma_lzma_preset(&opt, 0);
        opt.lc = lhdr[0] % 9u;
        uint32_t rp = lhdr[0] / 9u;
        opt.lp = rp % 5u;
        opt.pb = rp / 5u;
        uint32_t d = smg_rd32_le(lhdr + 1);
        opt.dict_size = d < 4096u ? 4096u : d;
        lzma_filter flt[2] = {
            { .id = LZMA_FILTER_LZMA1, .options = &opt },
            { .id = LZMA_VLI_UNKNOWN, .options = NULL }
        };
        cs->lstrm = (lzma_stream)LZMA_STREAM_INIT;
        if (lzma_raw_decoder(&cs->lstrm, flt) != LZMA_OK) return smg_err_new(44, "error iniciando LZMA1 Inno");
        cs->l_init = true;
    } else if (loc->compression == INNO_COMP_LZMA2) {
        uint8_t prop = 0;
        err = raw_slice_read(cs, &prop, 1, &got);
        if (!smg_is_ok(err)) return err;
        if (got != 1 || prop > 40) return smg_err_new(44, "cabecera LZMA2 de datos Inno inválida");
        lzma_options_lzma opt;
        lzma_lzma_preset(&opt, 0);
        opt.dict_size = (prop == 40) ? 0xFFFFFFFFu : ((2u | (prop & 1u)) << ((prop / 2u) + 11u));
        lzma_filter flt[2] = {
            { .id = LZMA_FILTER_LZMA2, .options = &opt },
            { .id = LZMA_VLI_UNKNOWN, .options = NULL }
        };
        cs->lstrm = (lzma_stream)LZMA_STREAM_INIT;
        if (lzma_raw_decoder(&cs->lstrm, flt) != LZMA_OK) return smg_err_new(44, "error iniciando LZMA2 Inno");
        cs->l_init = true;
    } else if (loc->compression != INNO_COMP_STORED) {
        return smg_err_new(44, "compresión Inno no soportada (BZip2)");
    }

    cs->active = true;
    return SMG_OK;
}

static smg_err_t chunk_stream_read(chunk_stream_t *cs, uint8_t *dst, size_t n) {
    size_t got_total = 0;
    while (got_total < n) {
        if (cs->chunk_comp == INNO_COMP_STORED) {
            size_t got = 0;
            smg_err_t err = raw_slice_read(cs, dst + got_total, n - got_total, &got);
            if (!smg_is_ok(err)) return err;
            if (got == 0) return smg_err_new(44, "chunk Inno truncado");
            got_total += got;
            cs->decomp_pos += got;
        } else if (cs->chunk_comp == INNO_COMP_ZLIB) {
            if (cs->zstrm.avail_in == 0) {
                size_t got = 0;
                smg_err_t err = raw_slice_read(cs, cs->in_buf, sizeof(cs->in_buf), &got);
                if (!smg_is_ok(err)) return err;
                cs->zstrm.next_in = cs->in_buf;
                cs->zstrm.avail_in = (uInt)got;
            }
            cs->zstrm.next_out = dst + got_total;
            cs->zstrm.avail_out = (uInt)(n - got_total);
            int zr = inflate(&cs->zstrm, Z_NO_FLUSH);
            size_t prod = (n - got_total) - cs->zstrm.avail_out;
            got_total += prod;
            cs->decomp_pos += prod;
            if (zr == Z_STREAM_END && got_total < n) return smg_err_new(44, "chunk zlib Inno truncado");
            if (zr != Z_OK && zr != Z_STREAM_END) return smg_err_new(44, "error descomprimiendo chunk zlib Inno");
            if (prod == 0 && cs->zstrm.avail_in == 0 && cs->comp_rem == 0) return smg_err_new(44, "chunk zlib Inno incompleto");
        } else {
            if (cs->lstrm.avail_in == 0 && cs->comp_rem > 0) {
                size_t got = 0;
                smg_err_t err = raw_slice_read(cs, cs->in_buf, sizeof(cs->in_buf), &got);
                if (!smg_is_ok(err)) return err;
                cs->lstrm.next_in = cs->in_buf;
                cs->lstrm.avail_in = got;
            }
            cs->lstrm.next_out = dst + got_total;
            cs->lstrm.avail_out = n - got_total;
            lzma_action act = (cs->comp_rem == 0 && cs->lstrm.avail_in == 0) ? LZMA_FINISH : LZMA_RUN;
            lzma_ret lr = lzma_code(&cs->lstrm, act);
            size_t prod = (n - got_total) - cs->lstrm.avail_out;
            got_total += prod;
            cs->decomp_pos += prod;
            if (lr == LZMA_STREAM_END && got_total < n) return smg_err_new(44, "chunk LZMA Inno truncado");
            if (lr != LZMA_OK && lr != LZMA_STREAM_END) return smg_err_new(44, "error descomprimiendo chunk LZMA Inno");
            if (prod == 0 && cs->lstrm.avail_in == 0 && cs->comp_rem == 0) return smg_err_new(44, "chunk LZMA Inno incompleto");
        }
    }
    return SMG_OK;
}

/* Apply inverse x86 CALL/JMP filter in-place using AVX2 smg_find_e8e9() */
static size_t apply_inno_filter(smg_inno_filter_t filt, uint8_t *buf, size_t len, uint64_t start, bool is_last) {
    if (filt == INNO_FILT_NONE || len < 5) return is_last ? len : (len > 4 ? len - 4 : 0);

    size_t limit = is_last ? len : (len + 1);
    size_t pos = 0;
    while (pos + 5 < limit) {
        size_t max_scan = (limit - 5) - pos;
        size_t skip = smg_find_e8e9(buf + pos, max_scan);
        pos += skip;
        if (pos + 5 >= limit) break;

        if (filt == INNO_FILT_4108) {
            uint32_t base = (uint32_t)(start + pos + 5);
            uint32_t addr = smg_rd32_le(buf + pos + 1) - base;
            smg_wr32_le(buf + pos + 1, addr);
            pos += 5;
        } else {
            if (((start + pos) & 0xFFFFu) > (65536u - 5u)) {
                pos += 1;
                continue;
            }
            if (buf[pos + 4] != 0x00u && buf[pos + 4] != 0xFFu) {
                pos += 5;
                continue;
            }
            uint32_t base = (uint32_t)(start + pos + 5) & 0x00FFFFFFu;
            uint32_t raw24 = ((uint32_t)buf[pos + 1]) | ((uint32_t)buf[pos + 2] << 8) | ((uint32_t)buf[pos + 3] << 16);
            uint32_t rel = (raw24 - base) & 0x00FFFFFFu;
            if (filt == INNO_FILT_5309 && (rel & (1u << 23))) {
                buf[pos + 4] = (uint8_t)~buf[pos + 4];
            }
            buf[pos + 1] = (uint8_t)(rel & 0xFFu);
            buf[pos + 2] = (uint8_t)((rel >> 8) & 0xFFu);
            buf[pos + 3] = (uint8_t)((rel >> 16) & 0xFFu);
            pos += 5;
        }
    }
    return is_last ? len : pos;
}

typedef struct {
    smg_inno_csum_kind_t kind;
    uLong       adler;
    smg_crc32_t crc;
    smg_md5_t   md5;
    inno_sha1_t sha1;
    smg_sha256_t sha256;
} loc_hasher_t;

static void lh_init(loc_hasher_t *h, smg_inno_csum_kind_t kind) {
    h->kind = kind;
    switch (kind) {
    case INNO_CSUM_ADLER32: h->adler = adler32(0L, Z_NULL, 0); break;
    case INNO_CSUM_CRC32:   smg_crc32_init(&h->crc, SMG_CRC_IEEE); break;
    case INNO_CSUM_MD5:     smg_md5_init(&h->md5); break;
    case INNO_CSUM_SHA1:    sha1_init(&h->sha1); break;
    case INNO_CSUM_SHA256:  smg_sha256_init(&h->sha256); break;
    }
}

static void lh_update(loc_hasher_t *h, const uint8_t *p, size_t n) {
    if (n == 0) return;
    switch (h->kind) {
    case INNO_CSUM_ADLER32: h->adler = adler32(h->adler, p, (uInt)n); break;
    case INNO_CSUM_CRC32:   smg_crc32_update(&h->crc, p, n); break;
    case INNO_CSUM_MD5:     smg_md5_update(&h->md5, p, n); break;
    case INNO_CSUM_SHA1:    sha1_update(&h->sha1, p, n); break;
    case INNO_CSUM_SHA256:  smg_sha256_update(&h->sha256, p, n); break;
    }
}

static bool lh_verify(loc_hasher_t *h, const uint8_t expected[32]) {
    uint8_t dig[32];
    switch (h->kind) {
    case INNO_CSUM_ADLER32: return (uint32_t)h->adler == smg_rd32_le(expected);
    case INNO_CSUM_CRC32:   return smg_crc32_final(&h->crc) == smg_rd32_le(expected);
    case INNO_CSUM_MD5:     smg_md5_final(&h->md5, dig); return memcmp(dig, expected, 16) == 0;
    case INNO_CSUM_SHA1:    sha1_final(&h->sha1, dig); return memcmp(dig, expected, 20) == 0;
    case INNO_CSUM_SHA256:  smg_sha256_final(&h->sha256, dig); return memcmp(dig, expected, 32) == 0;
    }
    return false;
}

smg_err_t smg_inno_extract_all(const smg_inno_t *inno,
                               smg_inno_file_begin_cb on_begin,
                               smg_inno_chunk_cb on_chunk,
                               smg_inno_file_end_cb on_end,
                               void *user) {
    chunk_stream_t cs;
    memset(&cs, 0, sizeof(cs));
    cs.inno = inno;
    cs.fd = -1;

    uint8_t *buf = malloc(65536);
    if (!buf) return smg_err_new(24, "sin memoria");

    smg_err_t err = SMG_OK;
    for (size_t i = 0; i < inno->file_count; i++) {
        const smg_inno_file_t *f = &inno->files[i];
        if (f->location >= inno->location_count) continue;
        const smg_inno_loc_t *loc = &inno->locations[f->location];

        if (on_begin) {
            bool want = on_begin(i, f, loc->file_size, user, &err);
            if (!smg_is_ok(err)) break;
            if (!want) continue;
        }

        err = chunk_stream_open(&cs, loc);
        if (!smg_is_ok(err)) break;

        /* Skip forward inside solid chunk if needed */
        while (cs.decomp_pos < loc->file_offset) {
            uint64_t gap = loc->file_offset - cs.decomp_pos;
            size_t step = gap < 65536 ? (size_t)gap : 65536;
            err = chunk_stream_read(&cs, buf, step);
            if (!smg_is_ok(err)) break;
        }
        if (!smg_is_ok(err)) break;

        loc_hasher_t lh;
        lh_init(&lh, loc->csum_kind);

        uint64_t rem = loc->file_size;
        uint64_t file_pos = 0;
        size_t carry = 0;

        while (rem > 0 || carry > 0) {
            size_t to_read = 65536 - carry;
            if ((uint64_t)to_read > rem) to_read = (size_t)rem;
            if (to_read > 0) {
                err = chunk_stream_read(&cs, buf + carry, to_read);
                if (!smg_is_ok(err)) break;
                rem -= to_read;
            }
            size_t total = carry + to_read;
            bool is_last = (rem == 0);
            size_t emit = (loc->filter == INNO_FILT_NONE)
                ? total
                : apply_inno_filter(loc->filter, buf, total, file_pos, is_last);

            if (emit > 0) {
                lh_update(&lh, buf, emit);
                if (on_chunk && !on_chunk(buf, emit, user, &err)) {
                    if (smg_is_ok(err)) err = smg_err_new(44, "extracción Inno cancelada");
                    break;
                }
                file_pos += emit;
            }
            carry = total - emit;
            if (carry > 0) memmove(buf, buf + emit, carry);
            if (is_last) break;
        }
        if (!smg_is_ok(err)) break;

        if (!lh_verify(&lh, loc->checksum)) {
            err = smg_err_new(44, "checksum inválido al extraer archivo Inno");
            break;
        }

        if (on_end) {
            if (!on_end(i, f, user, &err)) {
                if (smg_is_ok(err)) err = smg_err_new(44, "fallo finalizando archivo Inno");
                break;
            }
        }
    }

    free(buf);
    chunk_stream_close(&cs);
    return err;
}
