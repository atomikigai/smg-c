/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_INNO_H
#define SMG_INNO_H

#include "common/smg_types.h"

/* Inno RunFlags (bitmask matching smg scan/native needs) */
#define SMG_INNO_RUN_SHELL_EXECUTE   (1u << 0)
#define SMG_INNO_RUN_POST_INSTALL    (1u << 1)
#define SMG_INNO_RUN_UNCHECKED       (1u << 2)
#define SMG_INNO_RUN_SKIP_IF_SILENT  (1u << 3)

/* Inno FileFlags (bitmask matching smg native eligibility checks) */
#define SMG_INNO_FILE_DELETE_AFTER_INSTALL     (1u << 0)
#define SMG_INNO_FILE_REGISTER_SERVER          (1u << 1)
#define SMG_INNO_FILE_REGISTER_TYPE_LIB        (1u << 2)
#define SMG_INNO_FILE_ONLY_IF_DEST_FILE_EXISTS (1u << 3)
#define SMG_INNO_FILE_DONT_COPY                (1u << 4)
#define SMG_INNO_FILE_GAC_INSTALL              (1u << 5)
#define SMG_INNO_FILE_DOWNLOAD                 (1u << 6)
#define SMG_INNO_FILE_EXTRACT_ARCHIVE          (1u << 7)

/* Inno FileType */
#define SMG_INNO_FTYPE_USER_FILE     0u
#define SMG_INNO_FTYPE_UNINSTALL_EXE 1u
#define SMG_INNO_FTYPE_REGSVR_EXE    2u

/* Inno Compression */
typedef enum {
    INNO_COMP_STORED = 0,
    INNO_COMP_ZLIB   = 1,
    INNO_COMP_BZIP2  = 2,
    INNO_COMP_LZMA1  = 3,
    INNO_COMP_LZMA2  = 4
} smg_inno_comp_t;

typedef enum {
    INNO_FILT_NONE = 0,
    INNO_FILT_4108 = 1,
    INNO_FILT_5200 = 2,
    INNO_FILT_5309 = 3
} smg_inno_filter_t;

typedef enum {
    INNO_CSUM_ADLER32 = 0,
    INNO_CSUM_CRC32   = 1,
    INNO_CSUM_MD5     = 2,
    INNO_CSUM_SHA1    = 3,
    INNO_CSUM_SHA256  = 4
} smg_inno_csum_kind_t;

typedef struct {
    char    *name;
    char    *parameters;
    uint32_t flags;
} smg_inno_run_t;

typedef struct {
    const char *root; /* static string e.g. "HKEY_LOCAL_MACHINE" */
    char       *key;
    char       *name;
    char       *value;
} smg_inno_reg_t;

typedef struct {
    char   *name;
    char   *description;
    char   *languages;
    char   *types;
    uint8_t flags; /* bit 0 = FIXED */
} smg_inno_comp_entry_t;

typedef struct {
    char    *source;
    char    *destination;
    char    *install_font_name;
    uint32_t location;
    int16_t  permission;
    uint32_t flags;
    uint8_t  file_type;
} smg_inno_file_t;

typedef struct {
    uint32_t             first_slice;
    uint32_t             last_slice;
    uint64_t             start_offset;
    uint64_t             file_offset;
    uint64_t             file_size;
    uint64_t             chunk_compressed_size;
    smg_inno_comp_t      compression;
    smg_inno_filter_t    filter;
    bool                 encrypted;
    smg_inno_csum_kind_t csum_kind;
    uint8_t              checksum[32];
} smg_inno_loc_t;

typedef struct {
    char    *setup_path;
    char    *version_str;
    char    *app_name;
    char    *base_filename;
    uint32_t slices_per_disk;
    uint64_t data_offset;
    smg_inno_comp_t header_compression;

    /* Raw compiled PascalScript [Code] blob (NULL if absent) */
    uint8_t *compiled_code;
    size_t   compiled_code_len;

    /* First wizard image blob (for `smg plan` cover fallback) */
    uint8_t *wizard_image0;
    size_t   wizard_image0_len;

    /* Counts needed by native::plan */
    size_t language_count;
    size_t task_count;
    size_t directory_count;
    size_t ini_count;
    size_t delete_count;

    /* Parsed tables */
    smg_inno_comp_entry_t *components;
    size_t                 component_count;

    smg_inno_file_t *files;
    size_t           file_count;

    smg_inno_reg_t *registry;
    size_t          registry_count;

    smg_inno_run_t *run_entries;
    size_t          run_count;

    smg_inno_run_t *uninstall_run_entries;
    size_t          uninstall_run_count;

    smg_inno_loc_t *locations;
    size_t          location_count;
} smg_inno_t;

/* Streaming extraction callback: return false to abort with error */
typedef bool (*smg_inno_chunk_cb)(const uint8_t *data, size_t len, void *user, smg_err_t *err);

/* Open & parse an Inno Setup installer (header + all metadata + file locations) */
smg_err_t smg_inno_open(const char *path, smg_inno_t *out);
void      smg_inno_free(smg_inno_t *inno);

/* Streaming extractor for all files (maintains open solid chunk decompressor across files!).
 * Calls on_begin(file_index, file, user) -> if returns false, skips file; else streams chunks
 * via on_chunk and finishes with on_end(file_index, file, ok, user). */
typedef bool (*smg_inno_file_begin_cb)(size_t idx, const smg_inno_file_t *f, uint64_t file_size, void *user, smg_err_t *err);
typedef bool (*smg_inno_file_end_cb)(size_t idx, const smg_inno_file_t *f, void *user, smg_err_t *err);

smg_err_t smg_inno_extract_all(const smg_inno_t *inno,
                               smg_inno_file_begin_cb on_begin,
                               smg_inno_chunk_cb on_chunk,
                               smg_inno_file_end_cb on_end,
                               void *user);

#endif /* SMG_INNO_H */
