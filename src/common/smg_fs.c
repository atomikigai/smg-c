/* SPDX-License-Identifier: GPL-3.0-only */
#include "common/smg_fs.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

bool smg_path_exists(const char *path) {
    struct stat st;
    return path && stat(path, &st) == 0;
}

bool smg_path_is_file(const char *path) {
    struct stat st;
    return path && stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

bool smg_path_is_dir(const char *path) {
    struct stat st;
    return path && stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

bool smg_path_is_symlink(const char *path) {
    struct stat st;
    return path && lstat(path, &st) == 0 && S_ISLNK(st.st_mode);
}

bool smg_path_is_regular_lstat(const char *path) {
    struct stat st;
    return path && lstat(path, &st) == 0 && S_ISREG(st.st_mode);
}

bool smg_path_is_dir_lstat(const char *path) {
    struct stat st;
    return path && lstat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

bool smg_dir_is_empty(const char *path, bool *out_empty, smg_err_t *err) {
    DIR *d = opendir(path);
    if (!d) {
        if (err) *err = smg_err_io("leer directorio", path, errno);
        return false;
    }
    bool empty = true;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0) {
            empty = false;
            break;
        }
    }
    closedir(d);
    *out_empty = empty;
    return true;
}

smg_err_t smg_mkdir_p(const char *path, mode_t mode) {
    if (!path || !*path) return smg_err_new(24, "ruta vacía");
    char *tmp = smg_strdup(path);
    if (!tmp) return smg_err_new(24, "sin memoria");

    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
                int e = errno;
                smg_err_t err = smg_err_io("crear directorio", tmp, e);
                free(tmp);
                return err;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0) {
        int e = errno;
        if (e != EEXIST || !smg_path_is_dir(tmp)) {
            smg_err_t err = smg_err_io("crear directorio", tmp, e);
            free(tmp);
            return err;
        }
    }
    free(tmp);
    return SMG_OK;
}

smg_err_t smg_rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno == ENOENT) return SMG_OK;
        return smg_err_io("examinar", path, errno);
    }
    if (!S_ISDIR(st.st_mode)) {
        if (unlink(path) != 0 && errno != ENOENT) {
            return smg_err_io("eliminar", path, errno);
        }
        return SMG_OK;
    }
    DIR *d = opendir(path);
    if (!d) {
        if (errno == ENOENT) return SMG_OK;
        return smg_err_io("leer directorio", path, errno);
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char *child = smg_path_join(path, de->d_name);
        if (!child) {
            closedir(d);
            return smg_err_new(24, "sin memoria");
        }
        smg_err_t err = smg_rm_rf(child);
        free(child);
        if (!smg_is_ok(err)) {
            closedir(d);
            return err;
        }
    }
    closedir(d);
    if (rmdir(path) != 0 && errno != ENOENT) {
        return smg_err_io("eliminar directorio", path, errno);
    }
    return SMG_OK;
}

smg_err_t smg_read_all_fd(int fd, void *buf, size_t n, size_t *out_read) {
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return smg_err_io_bare(errno);
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    if (out_read) *out_read = got;
    return SMG_OK;
}

smg_err_t smg_pread_exact(int fd, void *buf, size_t n, uint64_t off, const char *op, const char *path) {
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(fd, p + got, n - got, (off_t)(off + got));
        if (r < 0) {
            if (errno == EINTR) continue;
            return smg_err_io(op, path, errno);
        }
        if (r == 0) {
            return smg_err_new(44, "%s '%s': fin de archivo inesperado", op, path ? path : "");
        }
        got += (size_t)r;
    }
    return SMG_OK;
}

smg_err_t smg_write_all_fd(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, p + sent, n - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return smg_err_io_bare(errno);
        }
        sent += (size_t)w;
    }
    return SMG_OK;
}

smg_err_t smg_copy_file(const char *src, const char *dst, mode_t mode) {
    int in_fd = open(src, O_RDONLY | O_CLOEXEC);
    if (in_fd < 0) return smg_err_io("abrir", src, errno);

    int out_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (out_fd < 0) {
        int e = errno;
        close(in_fd);
        return smg_err_io("crear", dst, e);
    }

    uint8_t *buf = malloc(262144);
    if (!buf) {
        close(in_fd);
        close(out_fd);
        return smg_err_new(24, "sin memoria");
    }

    smg_err_t res = SMG_OK;
    for (;;) {
        ssize_t r = read(in_fd, buf, 262144);
        if (r < 0) {
            if (errno == EINTR) continue;
            res = smg_err_io("leer", src, errno);
            break;
        }
        if (r == 0) break;
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = write(out_fd, buf + off, (size_t)r - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                res = smg_err_io("escribir", dst, errno);
                break;
            }
            off += (size_t)w;
        }
        if (!smg_is_ok(res)) break;
    }

    free(buf);
    close(in_fd);
    if (close(out_fd) != 0 && smg_is_ok(res)) {
        res = smg_err_io("cerrar", dst, errno);
    }
    return res;
}

smg_err_t smg_copy_file_unlink_dst(const char *src, const char *dst) {
    if (unlink(dst) != 0 && errno != ENOENT) {
        return smg_err_io("eliminar", dst, errno);
    }
    return smg_copy_file(src, dst, 0644);
}

smg_err_t smg_read_file_cap(const char *path, size_t max_bytes, smg_buf_t *out) {
    smg_buf_init(out);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return smg_err_io("leer", path, errno);

    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
        size_t want = (size_t)st.st_size;
        if (max_bytes > 0 && want > max_bytes) want = max_bytes;
        if (!smg_buf_reserve(out, want)) {
            close(fd);
            return smg_err_new(24, "sin memoria");
        }
    }

    uint8_t chunk[65536];
    for (;;) {
        size_t to_read = sizeof(chunk);
        if (max_bytes > 0) {
            if (out->len >= max_bytes) break;
            if (to_read > max_bytes - out->len) to_read = max_bytes - out->len;
        }
        ssize_t r = read(fd, chunk, to_read);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            smg_buf_free(out);
            return smg_err_io("leer", path, e);
        }
        if (r == 0) break;
        if (!smg_buf_append(out, chunk, (size_t)r)) {
            close(fd);
            smg_buf_free(out);
            return smg_err_new(24, "sin memoria");
        }
    }
    close(fd);
    if (!out->data) {
        if (!smg_buf_reserve(out, 0)) return smg_err_new(24, "sin memoria");
        out->data[0] = '\0';
    }
    return SMG_OK;
}

smg_err_t smg_mktemp_file_in(const char *dir, const char *prefix, char **out_path, int *out_fd) {
    char *tmpl = smg_asprintf("%s/%sXXXXXX", dir, prefix ? prefix : ".smg-tmp-");
    if (!tmpl) return smg_err_new(24, "sin memoria");
    int fd = mkostemp(tmpl, O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        free(tmpl);
        return smg_err_io("crear temporal", dir, e);
    }
    *out_path = tmpl;
    *out_fd = fd;
    return SMG_OK;
}

smg_err_t smg_mktemp_dir_in(const char *dir, const char *prefix, char **out_path) {
    char *tmpl = smg_asprintf("%s/%sXXXXXX", dir, prefix ? prefix : ".smg-dir-");
    if (!tmpl) return smg_err_new(24, "sin memoria");
    if (!mkdtemp(tmpl)) {
        int e = errno;
        free(tmpl);
        return smg_err_io("crear directorio temporal", dir, e);
    }
    *out_path = tmpl;
    return SMG_OK;
}

smg_err_t smg_atomic_write(const char *path, const void *data, size_t len, mode_t mode) {
    char *parent = smg_path_parent(path);
    if (!parent) return smg_err_new(24, "ruta sin directorio padre: %s", path);
    smg_err_t err = smg_mkdir_p(parent, 0755);
    if (!smg_is_ok(err)) {
        free(parent);
        return err;
    }
    char *tmp_path = NULL;
    int fd = -1;
    err = smg_mktemp_file_in(parent, ".smg-write-", &tmp_path, &fd);
    free(parent);
    if (!smg_is_ok(err)) return err;

    const uint8_t *p = data;
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = write(fd, p + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            unlink(tmp_path);
            free(tmp_path);
            return smg_err_io("escribir", path, e);
        }
        sent += (size_t)w;
    }
    if (fchmod(fd, mode) != 0) {
        int e = errno;
        close(fd);
        unlink(tmp_path);
        free(tmp_path);
        return smg_err_io("ajustar permisos", path, e);
    }
    if (close(fd) != 0) {
        int e = errno;
        unlink(tmp_path);
        free(tmp_path);
        return smg_err_io("cerrar", path, e);
    }
    if (rename(tmp_path, path) != 0) {
        int e = errno;
        unlink(tmp_path);
        free(tmp_path);
        return smg_err_io("publicar", path, e);
    }
    free(tmp_path);
    return SMG_OK;
}

smg_err_t smg_publish_noclobber(const char *tmp_path, const char *dst_path, const char *op) {
    if (link(tmp_path, dst_path) != 0) {
        int e = errno;
        unlink(tmp_path);
        return smg_err_io(op, dst_path, e);
    }
    unlink(tmp_path);
    return SMG_OK;
}

smg_err_t smg_flock_nb(const char *lock_path, int *out_fd, bool *out_busy) {
    *out_fd = -1;
    if (out_busy) *out_busy = false;
    int fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return smg_err_io("abrir bloqueo", lock_path, errno);
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int e = errno;
        close(fd);
        if (e == EWOULDBLOCK || e == EAGAIN) {
            if (out_busy) *out_busy = true;
            return SMG_OK;
        }
        return smg_err_io("bloquear", lock_path, e);
    }
    *out_fd = fd;
    return SMG_OK;
}

void smg_funlock_close(int *fd) {
    if (fd && *fd >= 0) {
        flock(*fd, LOCK_UN);
        close(*fd);
        *fd = -1;
    }
}

bool smg_available_space(const char *path, uint64_t *out_bytes) {
    if (!path || !*path) return false;
    char *cur = smg_strdup(path);
    if (!cur) return false;
    bool ok = false;
    for (;;) {
        struct statvfs sv;
        if (statvfs(cur, &sv) == 0) {
            *out_bytes = (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
            ok = true;
            break;
        }
        char *parent = smg_path_parent(cur);
        if (!parent || strcmp(parent, cur) == 0) {
            free(parent);
            break;
        }
        free(cur);
        cur = parent;
    }
    free(cur);
    return ok;
}

char *smg_canonicalize(const char *path) {
    if (!path) return NULL;
    char buf[PATH_MAX];
    if (!realpath(path, buf)) return NULL;
    return smg_strdup(buf);
}

char *smg_resolve_self_exe(void) {
    char buf[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return NULL;
    buf[n] = '\0';
    return smg_strdup(buf);
}

smg_err_t smg_data_root(char **out_root) {
    const char *xdg = getenv("XDG_DATA_HOME");
    if (xdg && xdg[0] == '/') {
        *out_root = smg_path_join(xdg, "secure-my-games");
        return *out_root ? SMG_OK : smg_err_new(24, "sin memoria");
    }
    const char *home = getenv("HOME");
    if (home && home[0] == '/') {
        *out_root = smg_asprintf("%s/.local/share/secure-my-games", home);
        return *out_root ? SMG_OK : smg_err_new(24, "sin memoria");
    }
    return smg_err_new(23, "define HOME o XDG_DATA_HOME absoluto");
}

bool smg_path_has_prefix(const char *path, const char *prefix) {
    if (!path || !prefix) return false;
    size_t lp = strlen(prefix);
    while (lp > 1 && prefix[lp - 1] == '/') lp--;
    if (strncmp(path, prefix, lp) != 0) return false;
    return path[lp] == '\0' || path[lp] == '/' || (lp == 1 && prefix[0] == '/');
}

bool smg_find_in_path(const char *exe, char **out_path) {
    if (!exe || !*exe) return false;
    if (strchr(exe, '/')) {
        struct stat st;
        if (stat(exe, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0111)) {
            if (out_path) *out_path = smg_strdup(exe);
            return true;
        }
        return false;
    }
    const char *path_env = getenv("PATH");
    if (!path_env) return false;
    const char *p = path_env;
    while (*p) {
        const char *colon = strchr(p, ':');
        size_t len = colon ? (size_t)(colon - p) : strlen(p);
        char *dir = len ? smg_strndup(p, len) : smg_strdup(".");
        if (dir) {
            char *cand = smg_path_join(dir, exe);
            free(dir);
            if (cand) {
                struct stat st;
                if (stat(cand, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0111)) {
                    if (out_path) *out_path = cand;
                    else free(cand);
                    return true;
                }
                free(cand);
            }
        }
        if (!colon) break;
        p = colon + 1;
    }
    return false;
}

char *smg_read_text_trimmed(const char *path, size_t max_bytes) {
    smg_buf_t b;
    smg_err_t err = smg_read_file_cap(path, max_bytes, &b);
    if (!smg_is_ok(err)) {
        smg_err_free(&err);
        return NULL;
    }
    char *s = smg_str_trim_dup((const char *)b.data);
    smg_buf_free(&b);
    return s;
}
