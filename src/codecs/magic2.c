/* SPDX-License-Identifier: GPL-3.0-only */
#include "codecs/magic2.h"
#include "common/smg_fs.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

smg_err_t smg_magic2_inspect_file(const char *path,
                                  uint64_t offset,
                                  bool has_length,
                                  uint64_t length,
                                  smg_magic2_info_t *out) {
    memset(out, 0, sizeof(*out));

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return smg_err_io("abrir Magic2", path, errno);

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        return smg_err_io("medir Magic2", path, e);
    }
    uint64_t file_size = (st.st_size > 0) ? (uint64_t)st.st_size : 0;
    if (offset > file_size) {
        close(fd);
        return smg_err_new(44, "inicio del flujo Magic2 fuera del archivo");
    }
    uint64_t remaining = file_size - offset;
    if (has_length) {
        if (length > remaining) {
            close(fd);
            return smg_err_new(44, "longitud del flujo Magic2 fuera del archivo");
        }
        remaining = length;
    }

    if (remaining < 15) {
        close(fd);
        return smg_err_new(44, "no se pudo inspeccionar Magic2: cabecera Magic2 truncada");
    }

    uint8_t hdr[15];
    smg_err_t err = smg_pread_exact(fd, hdr, 15, offset, "ubicar Magic2", path);
    if (!smg_is_ok(err)) {
        close(fd);
        return err;
    }
    if (hdr[0] != 0x44 || hdr[1] != 0x48 || hdr[2] != 0x28) {
        close(fd);
        return smg_err_new(44, "no se pudo inspeccionar Magic2: cabecera Magic2 incompatible");
    }

    uint32_t prelude = smg_rd32_le(hdr + 11);
    uint64_t pos = offset + 15;
    remaining -= 15;

    if ((uint64_t)prelude > remaining) {
        close(fd);
        return smg_err_new(44, "no se pudo inspeccionar Magic2: bloque Magic2 truncado");
    }
    pos += prelude;
    remaining -= prelude;

    uint64_t records = 0;
    uint32_t largest = 0;
    bool terminated = false;

    while (remaining >= 4) {
        uint8_t sz_buf[4];
        err = smg_pread_exact(fd, sz_buf, 4, pos, "ubicar Magic2", path);
        if (!smg_is_ok(err)) {
            close(fd);
            return err;
        }
        uint32_t rec_sz = smg_rd32_le(sz_buf);
        pos += 4;
        remaining -= 4;

        if (rec_sz == 0) {
            terminated = true;
            if (remaining != 0) {
                close(fd);
                return smg_err_new(44, "no se pudo inspeccionar Magic2: datos después del terminador Magic2");
            }
            break;
        }
        if ((uint64_t)rec_sz > remaining) {
            close(fd);
            return smg_err_new(44, "no se pudo inspeccionar Magic2: bloque Magic2 truncado");
        }
        pos += rec_sz;
        remaining -= rec_sz;
        records++;
        if (rec_sz > largest) largest = rec_sz;
    }

    close(fd);
    if (!terminated) {
        return smg_err_new(44, "no se pudo inspeccionar Magic2: falta el terminador Magic2");
    }

    out->records = records;
    out->prelude_size = prelude;
    out->largest_record = largest;
    return SMG_OK;
}
