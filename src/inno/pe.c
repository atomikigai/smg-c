/* SPDX-License-Identifier: GPL-3.0-only */
/* PE32/PE32+ resource parser (RT_RCDATA for Inno SetupLoader, RT_GROUP_ICON/RT_ICON -> ICO -> PNG) */
#include "inno/pe.h"
#include "common/smg_crypto.h"

#include <fcntl.h>
#include <unistd.h>
#include <zlib.h>

typedef struct {
    uint32_t va;
    uint32_t vsize;
    uint32_t raw_size;
    uint32_t raw_off;
} pe_sec_t;

typedef struct {
    const uint8_t *buf;
    size_t         len;
    pe_sec_t      *secs;
    uint16_t       nsec;
    uint64_t       rsrc_base;
} pe_img_t;

static bool pe_u16(const uint8_t *b, size_t len, size_t off, uint16_t *out) {
    if (off > len || len - off < 2) return false;
    *out = smg_rd16_le(b + off);
    return true;
}

static bool pe_u32(const uint8_t *b, size_t len, size_t off, uint32_t *out) {
    if (off > len || len - off < 4) return false;
    *out = smg_rd32_le(b + off);
    return true;
}

bool smg_pe_is_valid_header(const uint8_t *pe, size_t len) {
    if (!pe || len < 0x40 || pe[0] != 'M' || pe[1] != 'Z') return false;
    uint32_t e = smg_rd32_le(pe + 0x3c);
    if ((size_t)e > len || len - (size_t)e < 4) return false;
    return memcmp(pe + e, "PE\0\0", 4) == 0;
}

static bool pe_rva_to_off(const pe_img_t *img, uint32_t rva, uint64_t *out_off) {
    for (uint16_t i = 0; i < img->nsec; i++) {
        uint32_t span = img->secs[i].vsize > img->secs[i].raw_size
                      ? img->secs[i].vsize : img->secs[i].raw_size;
        if (rva >= img->secs[i].va && (uint64_t)(rva - img->secs[i].va) < (uint64_t)span) {
            *out_off = (uint64_t)img->secs[i].raw_off + (uint64_t)(rva - img->secs[i].va);
            return true;
        }
    }
    return false;
}

static bool pe_parse_rsrc(const uint8_t *pe, size_t len, pe_img_t *img) {
    memset(img, 0, sizeof(*img));
    if (!smg_pe_is_valid_header(pe, len)) return false;

    uint32_t e = smg_rd32_le(pe + 0x3c);
    uint16_t nsec = 0, opt_sz = 0, magic = 0;
    if (!pe_u16(pe, len, (size_t)e + 6, &nsec) ||
        !pe_u16(pe, len, (size_t)e + 20, &opt_sz) ||
        nsec == 0 || nsec > 256) {
        return false;
    }
    size_t opt = (size_t)e + 24;
    if (!pe_u16(pe, len, opt, &magic)) return false;
    size_t dirs = (magic == 0x20bu) ? (opt + 112) : (opt + 96);
    uint32_t rsrc_rva = 0;
    if (!pe_u32(pe, len, dirs + 16, &rsrc_rva) || rsrc_rva == 0) return false;

    size_t sec_off = opt + opt_sz;
    if (sec_off > len || (size_t)nsec * 40 > len - sec_off) return false;

    pe_sec_t *secs = calloc(nsec, sizeof(pe_sec_t));
    if (!secs) return false;
    for (uint16_t i = 0; i < nsec; i++) {
        size_t s = sec_off + (size_t)i * 40;
        secs[i].vsize    = smg_rd32_le(pe + s + 8);
        secs[i].va       = smg_rd32_le(pe + s + 12);
        secs[i].raw_size = smg_rd32_le(pe + s + 16);
        secs[i].raw_off  = smg_rd32_le(pe + s + 20);
    }

    img->buf = pe;
    img->len = len;
    img->secs = secs;
    img->nsec = nsec;
    if (!pe_rva_to_off(img, rsrc_rva, &img->rsrc_base)) {
        free(secs);
        img->secs = NULL;
        return false;
    }
    return true;
}

static void pe_img_free(pe_img_t *img) {
    free(img->secs);
    img->secs = NULL;
}

static bool pe_dir_find_id(const pe_img_t *img, uint64_t dir_off, uint32_t target_id, uint32_t *out_entry_off) {
    uint16_t named = 0, by_id = 0;
    if (!pe_u16(img->buf, img->len, (size_t)dir_off + 12, &named) ||
        !pe_u16(img->buf, img->len, (size_t)dir_off + 14, &by_id)) {
        return false;
    }
    uint32_t total = (uint32_t)named + (uint32_t)by_id;
    if (total > 4096) total = 4096;
    for (uint32_t i = 0; i < total; i++) {
        size_t e = (size_t)dir_off + 16 + (size_t)i * 8;
        uint32_t id = 0, off = 0;
        if (!pe_u32(img->buf, img->len, e, &id) || !pe_u32(img->buf, img->len, e + 4, &off)) {
            return false;
        }
        if (id == target_id) {
            *out_entry_off = off;
            return true;
        }
    }
    return false;
}

static bool pe_leaf(const pe_img_t *img, uint32_t entry_off, uint64_t *out_off, uint32_t *out_size) {
    uint32_t cur = entry_off;
    for (int depth = 0; depth < 8 && (cur & 0x80000000u) != 0; depth++) {
        uint64_t dir = img->rsrc_base + (uint64_t)(cur & 0x7FFFFFFFu);
        uint16_t named = 0, by_id = 0;
        if (!pe_u16(img->buf, img->len, (size_t)dir + 12, &named) ||
            !pe_u16(img->buf, img->len, (size_t)dir + 14, &by_id)) {
            return false;
        }
        if ((uint32_t)named + (uint32_t)by_id == 0) return false;
        if (!pe_u32(img->buf, img->len, (size_t)dir + 20, &cur)) return false;
    }
    if ((cur & 0x80000000u) != 0) return false;
    uint64_t data_entry = img->rsrc_base + (uint64_t)cur;
    uint32_t data_rva = 0, data_sz = 0;
    if (!pe_u32(img->buf, img->len, (size_t)data_entry, &data_rva) ||
        !pe_u32(img->buf, img->len, (size_t)data_entry + 4, &data_sz)) {
        return false;
    }
    uint64_t file_off = 0;
    if (!pe_rva_to_off(img, data_rva, &file_off)) return false;
    if (file_off > img->len || (uint64_t)data_sz > img->len - file_off) return false;
    *out_off = file_off;
    *out_size = data_sz;
    return true;
}

bool smg_pe_find_rcdata(const uint8_t *pe, size_t len, uint32_t res_id,
                        uint64_t *out_offset, uint32_t *out_size) {
    pe_img_t img;
    if (!pe_parse_rsrc(pe, len, &img)) return false;

    uint32_t rcdata_off = 0, item_off = 0;
    bool ok = pe_dir_find_id(&img, img.rsrc_base, 10u, &rcdata_off) &&
              (rcdata_off & 0x80000000u) != 0 &&
              pe_dir_find_id(&img, img.rsrc_base + (rcdata_off & 0x7FFFFFFFu), res_id, &item_off) &&
              pe_leaf(&img, item_off, out_offset, out_size);

    pe_img_free(&img);
    return ok;
}

bool smg_pe_extract_ico(const uint8_t *pe, size_t len, smg_buf_t *out_ico) {
    smg_buf_init(out_ico);
    pe_img_t img;
    if (!pe_parse_rsrc(pe, len, &img)) return false;

    uint32_t grp_off = 0, ico_dir_off = 0;
    if (!pe_dir_find_id(&img, img.rsrc_base, 14u, &grp_off) ||
        !pe_dir_find_id(&img, img.rsrc_base, 3u, &ico_dir_off) ||
        (ico_dir_off & 0x80000000u) == 0) {
        pe_img_free(&img);
        return false;
    }

    uint64_t grp_file_off = 0;
    uint32_t grp_sz = 0;
    if (!pe_leaf(&img, grp_off, &grp_file_off, &grp_sz) || grp_sz < 6) {
        pe_img_free(&img);
        return false;
    }
    const uint8_t *grp = pe + grp_file_off;
    uint16_t count = smg_rd16_le(grp + 4);
    if (count == 0 || (uint32_t)count * 14u + 6u > grp_sz) {
        pe_img_free(&img);
        return false;
    }

    typedef struct {
        uint8_t        head[12];
        const uint8_t *data;
        uint32_t       size;
    } ico_item_t;

    ico_item_t *items = calloc(count, sizeof(ico_item_t));
    if (!items) { pe_img_free(&img); return false; }

    uint64_t icons_dir = img.rsrc_base + (ico_dir_off & 0x7FFFFFFFu);
    size_t valid = 0;
    for (uint16_t i = 0; i < count; i++) {
        const uint8_t *g = grp + 6 + (size_t)i * 14;
        uint16_t id = smg_rd16_le(g + 12);
        uint32_t ent_off = 0;
        uint64_t foff = 0;
        uint32_t fsz = 0;
        if (pe_dir_find_id(&img, icons_dir, id, &ent_off) && pe_leaf(&img, ent_off, &foff, &fsz)) {
            memcpy(items[valid].head, g, 12);
            items[valid].data = pe + foff;
            items[valid].size = fsz;
            valid++;
        }
    }

    if (valid == 0) {
        free(items);
        pe_img_free(&img);
        return false;
    }

    uint8_t hdr[6] = { 0, 0, 1, 0, (uint8_t)(valid & 0xFF), (uint8_t)((valid >> 8) & 0xFF) };
    smg_buf_append(out_ico, hdr, 6);

    uint32_t data_off = (uint32_t)(6 + 16 * valid);
    for (size_t i = 0; i < valid; i++) {
        uint8_t dir_ent[16];
        memcpy(dir_ent, items[i].head, 8);
        smg_wr32_le(dir_ent + 8, items[i].size);
        smg_wr32_le(dir_ent + 12, data_off);
        smg_buf_append(out_ico, dir_ent, 16);
        data_off += items[i].size;
    }
    for (size_t i = 0; i < valid; i++) {
        smg_buf_append(out_ico, items[i].data, items[i].size);
    }

    free(items);
    pe_img_free(&img);
    return true;
}

/* Minimal, zero-libpng 8-bit RGBA PNG encoder using zlib + our PCLMULQDQ IEEE CRC-32 */
static void png_wr32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static bool png_append_chunk(smg_buf_t *out, const char type[4], const uint8_t *data, size_t len) {
    uint8_t hdr[8];
    png_wr32_be(hdr, (uint32_t)len);
    memcpy(hdr + 4, type, 4);
    if (!smg_buf_append(out, hdr, 8)) return false;
    if (len > 0 && !smg_buf_append(out, data, len)) return false;

    smg_crc32_t c;
    smg_crc32_init(&c, SMG_CRC_IEEE);
    smg_crc32_update(&c, type, 4);
    if (len > 0) smg_crc32_update(&c, data, len);
    uint8_t crc_b[4];
    png_wr32_be(crc_b, smg_crc32_final(&c));
    return smg_buf_append(out, crc_b, 4);
}

bool smg_ico_largest_png(const uint8_t *ico, size_t len, smg_buf_t *out_png) {
    smg_buf_init(out_png);
    if (!ico || len < 6) return false;
    uint16_t count = smg_rd16_le(ico + 4);
    if (count == 0 || (size_t)count * 16 + 6 > len) return false;

    size_t best_idx = SIZE_MAX;
    uint32_t best_w = 0;
    for (uint16_t i = 0; i < count; i++) {
        const uint8_t *e = ico + 6 + (size_t)i * 16;
        uint32_t w = e[0] == 0 ? 256u : (uint32_t)e[0];
        uint32_t sz = smg_rd32_le(e + 8);
        uint32_t off = smg_rd32_le(e + 12);
        if ((size_t)off > len || (size_t)sz > len - (size_t)off) continue;
        const uint8_t *cand = ico + off;
        bool is_png = (sz >= 8 && memcmp(cand, "\x89PNG\r\n\x1a\n", 8) == 0);
        uint16_t cbpp = (!is_png && sz >= 40) ? smg_rd16_le(cand + 14) : 0;
        bool is_dib = (!is_png && (cbpp == 32 || cbpp == 24) && smg_rd32_le(cand + 16) == 0);
        if (!is_png && !is_dib) continue;
        if (best_idx == SIZE_MAX || w > best_w) {
            best_w = w;
            best_idx = i;
        }
    }
    if (best_idx == SIZE_MAX) return false;

    const uint8_t *e = ico + 6 + best_idx * 16;
    uint32_t sz = smg_rd32_le(e + 8);
    uint32_t off = smg_rd32_le(e + 12);
    const uint8_t *blob = ico + off;

    /* Already PNG? */
    if (sz >= 8 && memcmp(blob, "\x89PNG\r\n\x1a\n", 8) == 0) {
        return smg_buf_append(out_png, blob, sz);
    }

    /* Parse BITMAPINFOHEADER (32-bit BGRA or 24-bit BGR + 1-bit AND mask, bottom-up) */
    if (sz < 40) return false;
    uint32_t hdr_sz = smg_rd32_le(blob + 0);
    uint32_t width  = smg_rd32_le(blob + 4);
    uint32_t height = smg_rd32_le(blob + 8) / 2u;
    uint16_t bpp    = smg_rd16_le(blob + 14);
    if ((bpp != 32 && bpp != 24) || width == 0 || width > 1024 || height == 0 || height > 1024) return false;
    size_t xor_stride = (bpp == 32) ? ((size_t)width * 4) : ((((size_t)width * 3) + 3u) & ~(size_t)3u);
    size_t and_stride = (((size_t)width + 31u) / 32u) * 4u;
    uint64_t xor_bytes = (uint64_t)xor_stride * (uint64_t)height;
    uint64_t and_bytes = (uint64_t)and_stride * (uint64_t)height;
    if (hdr_sz > sz || xor_bytes > (uint64_t)(sz - hdr_sz)) return false;
    bool has_and = (xor_bytes + and_bytes <= (uint64_t)(sz - hdr_sz));

    size_t row_bytes = (size_t)width * 4;
    size_t raw_len = (size_t)height * (1 + row_bytes);
    uint8_t *raw = malloc(raw_len);
    if (!raw) return false;

    const uint8_t *pix = blob + hdr_sz;
    const uint8_t *and_mask = has_and ? (pix + xor_bytes) : NULL;
    for (uint32_t y = 0; y < height; y++) {
        size_t sy = (size_t)(height - 1 - y);
        const uint8_t *src_row = pix + sy * xor_stride;
        const uint8_t *and_row = and_mask ? (and_mask + sy * and_stride) : NULL;
        uint8_t *dst_row = raw + (size_t)y * (1 + row_bytes);
        dst_row[0] = 0; /* filter type None */
        if (bpp == 32) {
            for (uint32_t x = 0; x < width; x++) {
                dst_row[1 + x * 4 + 0] = src_row[x * 4 + 2]; /* R */
                dst_row[1 + x * 4 + 1] = src_row[x * 4 + 1]; /* G */
                dst_row[1 + x * 4 + 2] = src_row[x * 4 + 0]; /* B */
                dst_row[1 + x * 4 + 3] = src_row[x * 4 + 3]; /* A */
            }
        } else {
            for (uint32_t x = 0; x < width; x++) {
                uint8_t a = 255;
                if (and_row && (((unsigned)and_row[x >> 3] >> (7u - (x & 7u))) & 1u)) a = 0;
                dst_row[1 + x * 4 + 0] = src_row[x * 3 + 2]; /* R */
                dst_row[1 + x * 4 + 1] = src_row[x * 3 + 1]; /* G */
                dst_row[1 + x * 4 + 2] = src_row[x * 3 + 0]; /* B */
                dst_row[1 + x * 4 + 3] = a;                  /* A */
            }
        }
    }

    uLongf zcap = compressBound((uLong)raw_len);
    uint8_t *zbuf = malloc(zcap);
    if (!zbuf) { free(raw); return false; }
    if (compress2(zbuf, &zcap, raw, (uLong)raw_len, 6) != Z_OK) {
        free(zbuf);
        free(raw);
        return false;
    }
    free(raw);

    static const uint8_t sig[8] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n' };
    uint8_t ihdr[13];
    png_wr32_be(ihdr + 0, width);
    png_wr32_be(ihdr + 4, height);
    ihdr[8]  = 8; /* bit depth */
    ihdr[9]  = 6; /* RGBA */
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;

    bool ok = smg_buf_append(out_png, sig, 8) &&
              png_append_chunk(out_png, "IHDR", ihdr, 13) &&
              png_append_chunk(out_png, "IDAT", zbuf, (size_t)zcap) &&
              png_append_chunk(out_png, "IEND", NULL, 0);
    free(zbuf);
    if (!ok) smg_buf_free(out_png);
    return ok;
}

bool smg_pe_is_wine_builtin(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    uint8_t buf[80];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    return n == 80 && buf[0] == 'M' && buf[1] == 'Z' &&
           memcmp(buf + 64, "Wine builtin DLL", 16) == 0;
}

bool smg_pe_is_native_dll(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    uint8_t buf[80];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n < 2 || buf[0] != 'M' || buf[1] != 'Z') return false;
    if (n == 80 && memcmp(buf + 64, "Wine builtin DLL", 16) == 0) return false;
    return true;
}
