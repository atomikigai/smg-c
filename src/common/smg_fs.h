/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_FS_H
#define SMG_FS_H

#include "common/smg_types.h"
#include <sys/types.h>

/* Basic filesystem predicates */
bool smg_path_exists(const char *path);
bool smg_path_is_file(const char *path);
bool smg_path_is_dir(const char *path);
bool smg_path_is_symlink(const char *path);
bool smg_path_is_regular_lstat(const char *path);
bool smg_path_is_dir_lstat(const char *path);
bool smg_dir_is_empty(const char *path, bool *out_empty, smg_err_t *err);

/* Directory & removal operations */
smg_err_t smg_mkdir_p(const char *path, mode_t mode);
smg_err_t smg_rm_rf(const char *path);
smg_err_t smg_copy_file(const char *src, const char *dst, mode_t mode);
smg_err_t smg_copy_file_unlink_dst(const char *src, const char *dst);

/* Safe full read/write helpers (handles EINTR & short reads/writes) */
smg_err_t smg_read_all_fd(int fd, void *buf, size_t n, size_t *out_read);
smg_err_t smg_pread_exact(int fd, void *buf, size_t n, uint64_t off, const char *op, const char *path);
smg_err_t smg_write_all_fd(int fd, const void *buf, size_t n);
smg_err_t smg_read_file_cap(const char *path, size_t max_bytes, smg_buf_t *out);
smg_err_t smg_atomic_write(const char *path, const void *data, size_t len, mode_t mode);
smg_err_t smg_publish_noclobber(const char *tmp_path, const char *dst_path, const char *op);

/* Temp files & directories */
smg_err_t smg_mktemp_file_in(const char *dir, const char *prefix, char **out_path, int *out_fd);
smg_err_t smg_mktemp_dir_in(const char *dir, const char *prefix, char **out_path);

/* Locking (non-blocking exclusive flock) */
smg_err_t smg_flock_nb(const char *lock_path, int *out_fd, bool *out_busy);
void      smg_funlock_close(int *fd);

/* Space & canonical paths */
bool      smg_available_space(const char *path, uint64_t *out_bytes);
char     *smg_canonicalize(const char *path);
char     *smg_resolve_self_exe(void);
smg_err_t smg_data_root(char **out_root);
bool      smg_path_has_prefix(const char *path, const char *prefix);
bool      smg_find_in_path(const char *exe, char **out_path);

/* Read file lines/trimmed content */
char     *smg_read_text_trimmed(const char *path, size_t max_bytes);

#endif /* SMG_FS_H */
