/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_RUNTIME_H
#define SMG_RUNTIME_H

#include "common/smg_types.h"

/* Global runtime lock (<root>/runtime.lock) */
smg_err_t smg_runtime_lock(const char *root, int *out_fd);
void      smg_runtime_unlock(int *fd);

/* Runtime helpers */
bool  smg_runtime_valid_id(const char *id);
bool  smg_runtime_usable(const char *dir);
char *smg_runtime_wine_bin(const char *runtime, const char *name);
char *smg_runtime_system_wine(void);
void  smg_runtime_detect(const char *root_opt, smg_strvec_t *out);
char *smg_runtime_selected(const char *root);

/* HTTPS download helper via curl */
smg_err_t smg_https_download(const char *url, const char *dst_path, uint64_t connect_s, uint64_t max_s);

/* CLI entry point for `smg runtime ...` */
smg_err_t smg_runtime_cli(int argc, char **argv);

#endif /* SMG_RUNTIME_H */
