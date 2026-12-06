/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_SANDBOX_H
#define SMG_SANDBOX_H

#include "common/smg_types.h"
#include <sys/types.h>

typedef enum {
    SMG_DISP_NONE    = 0,
    SMG_DISP_PRIVATE = 1,
    SMG_DISP_HOST    = 2
} smg_display_kind_t;

typedef struct {
    smg_display_kind_t kind;
    int                num; /* for PRIVATE or HOST */
} smg_display_t;

typedef struct {
    const char *key;
    const char *val;
} smg_env_kv_t;

typedef struct {
    const char        *game_dir;
    const char        *runtime;
    const char        *prefix;
    const char        *setup_folder; /* optional -> S: */
    const char        *game_folder;  /* optional -> D: */
    const char        *tools_folder; /* optional -> T: */
    bool               network;
    bool               gpu;
    bool               audio;
    smg_display_t      display;
    uint64_t           memory_limit; /* 0 = unlimited */
    const smg_env_kv_t *env;
    size_t             env_count;
} smg_box_spec_t;

typedef struct {
    char *slice; /* NULL if no user cgroups */
} smg_mem_pool_t;

typedef struct {
    pid_t pid;
    int   display_num;
} smg_xvfb_t;

/* Host capability & display checks */
smg_err_t smg_sandbox_available(void);
bool      smg_sandbox_ntsync_usable(void);
bool      smg_sandbox_has_user_cgroups(void);
smg_err_t smg_sandbox_current_x11(smg_display_t *out);

/* Private Xvfb lifecycle */
smg_err_t smg_xvfb_start(smg_xvfb_t *out);
void      smg_xvfb_stop(smg_xvfb_t *x);

/* Shared systemd user slice memory pool */
smg_err_t smg_mem_pool_create(uint64_t limit, size_t workers, smg_mem_pool_t *out);
void      smg_mem_pool_destroy(smg_mem_pool_t *pool);

/* Drive symlinks & path mapping */
smg_err_t smg_sandbox_prepare_drives(const char *prefix,
                                     const char *game_folder,
                                     const char *tools_folder,
                                     const char *setup_folder);
char     *smg_sandbox_inside(const char *game_dir, const char *host_path);
smg_err_t smg_sandbox_windows_game_path(const char *game_folder, const char *file_path, char **out);

/* Append host system library bind args (/usr, /bin, /sbin, /lib*) to argv vector */
void smg_sandbox_bind_system_libs(smg_strvec_t *argv);

/* Build full argv ([systemd-run/nice] -> [pasta+nft] -> bwrap ... -- prog args...) */
smg_err_t smg_sandbox_build_argv(const smg_box_spec_t *spec,
                                 const smg_mem_pool_t *pool,
                                 const char *const *prog_argv,
                                 smg_strvec_t *out_argv);

/* Build argv for sandboxed Wine command: /bin/bash -c ... "$SMG_WINE" "$@" */
smg_err_t smg_sandbox_build_wine_argv(const smg_box_spec_t *spec,
                                      const smg_mem_pool_t *pool,
                                      const char *cwd_in_box,
                                      const char *const *wine_args,
                                      smg_strvec_t *out_argv);

/* Build argv for sandboxed Inno setup.exe with postinstall cut */
smg_err_t smg_sandbox_build_install_argv(const smg_box_spec_t *spec,
                                         const char *cwd_in_box,
                                         const char *inside_log,
                                         const char *done_marker,
                                         const char *const *wine_args,
                                         smg_strvec_t *out_argv);

/* CLI entry point for `smg box-check <game> [--network]` */
smg_err_t smg_box_check_cli(const char *game_id, bool network);

#endif /* SMG_SANDBOX_H */
