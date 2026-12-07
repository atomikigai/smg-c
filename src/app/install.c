/* SPDX-License-Identifier: GPL-3.0-only */
#include "app/cancel.h"
#include "app/install.h"
#include "app/inspect.h"
#include "app/native.h"
#include "app/prefix.h"
#include "app/prerequisites.h"
#include "app/progress.h"
#include "app/runtime.h"
#include "app/sandbox.h"
#include "app/scan.h"
#include "app/shortcut.h"
#include "app/unpack.h"
#include "codecs/archive.h"
#include "common/smg_crypto.h"
#include "common/smg_fs.h"
#include "common/smg_json.h"
#include "common/smg_proc.h"
#include "common/smg_sys.h"
#include "inno/inno.h"
#include "inno/pe.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static char *slugify(const char *raw) {
    smg_buf_t b;
    smg_buf_init(&b);
    bool prev_dash = false;
    for (const char *p = raw ? raw : ""; *p && b.len < 80; p++) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c)) {
            smg_buf_append_ch(&b, (char)tolower(c));
            prev_dash = false;
        } else if (c == '-' || c == '_' || isspace(c)) {
            if (b.len > 0 && !prev_dash) {
                smg_buf_append_ch(&b, '-');
                prev_dash = true;
            }
        }
    }
    while (b.len > 0 && b.data[b.len - 1] == '-') b.data[--b.len] = '\0';
    if (b.len == 0) {
        smg_buf_free(&b);
        return smg_strdup("juego");
    }
    return smg_buf_detach_cstr(&b);
}

static char *read_library_dir(const char *root) {
    char *lpath = smg_path_join(root, "library.json");
    if (!smg_path_is_file(lpath)) { free(lpath); return NULL; }
    yyjson_doc *doc = NULL;
    smg_err_t err = smg_json_read_file(lpath, &doc);
    free(lpath);
    if (!smg_is_ok(err)) { smg_err_free(&err); return NULL; }
    const char *lib = smg_json_get_str(yyjson_doc_get_root(doc), "library");
    char *res = (lib && lib[0] == '/') ? smg_strdup(lib) : NULL;
    yyjson_doc_free(doc);
    return res;
}

smg_err_t smg_library_cli(int argc, char **argv) {
    if (argc < 1) return smg_err_new(2, "uso: smg library <set DIR|show>");
    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) return err;

    if (strcmp(argv[0], "show") == 0) {
        char *lib = read_library_dir(root);
        free(root);
        if (!lib) return smg_err_new(44, "sin biblioteca configurada; usa 'smg library set /ruta/juegos' o pasa --dir");
        puts(lib);
        free(lib);
        return SMG_OK;
    }
    if (strcmp(argv[0], "set") == 0) {
        if (argc != 2) { free(root); return smg_err_new(2, "uso: smg library set <DIR>"); }
        if (argv[1][0] != '/') { free(root); return smg_err_new(44, "la biblioteca debe ser una ruta absoluta"); }
        err = smg_mkdir_p(argv[1], 0755);
        if (!smg_is_ok(err)) { free(root); return err; }
        char *canon = smg_canonicalize(argv[1]);
        if (!canon) { int e = errno; free(root); return smg_err_io("resolver biblioteca", argv[1], e); }

        yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
        yyjson_mut_val *o = yyjson_mut_obj(doc);
        yyjson_mut_doc_set_root(doc, o);
        yyjson_mut_obj_add_str(doc, o, "library", canon);
        char *lpath = smg_path_join(root, "library.json");
        err = smg_json_write_file(lpath, doc, false);
        free(lpath);
        yyjson_mut_doc_free(doc);
        free(root);
        if (smg_is_ok(err)) printf("Biblioteca: %s\n", canon);
        free(canon);
        return err;
    }
    free(root);
    return smg_err_new(2, "subcomando library desconocido: %s", argv[0]);
}

typedef struct {
    char    *id;
    char    *name;
    char    *status;
    char    *destination;
    char    *setup;
    char    *executable;
    char    *runtime;
    char    *game_dir;
    char    *icon;
    char    *cover;
    uint64_t updated_at_unix_ms;
    uint64_t verified_files;
    bool     setup_exists;
    bool     dest_exists;
} catalog_entry_t;

static void catalog_entry_free(catalog_entry_t *e) {
    if (!e) return;
    free(e->id);
    free(e->name);
    free(e->status);
    free(e->destination);
    free(e->setup);
    free(e->executable);
    free(e->runtime);
    free(e->game_dir);
    free(e->icon);
    free(e->cover);
}

static int catalog_cmp(const void *a, const void *b) {
    const catalog_entry_t *ea = (const catalog_entry_t *)a;
    const catalog_entry_t *eb = (const catalog_entry_t *)b;
    int ia = (ea->status && strcmp(ea->status, "installed") == 0) ? 0 : 1;
    int ib = (eb->status && strcmp(eb->status, "installed") == 0) ? 0 : 1;
    if (ia != ib) return ia - ib;
    if (ea->updated_at_unix_ms != eb->updated_at_unix_ms) {
        return (eb->updated_at_unix_ms > ea->updated_at_unix_ms) ? 1 : -1;
    }
    return strcmp(ea->name ? ea->name : "", eb->name ? eb->name : "");
}

smg_err_t smg_catalog_cli(int argc, char **argv) {
    bool json = false;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) json = true;
        else return smg_err_new(2, "uso: smg catalog [--json]");
    }

    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) return err;

    char *lib = read_library_dir(root);
    bool lib_configured = (lib != NULL);
    if (!lib) {
        const char *home = getenv("HOME");
        if (home && home[0] == '/') lib = smg_path_join(home, "Juegos");
    }
    uint64_t free_bytes = 0;
    bool has_free = lib && smg_available_space(lib, &free_bytes);

    catalog_entry_t *entries = NULL;
    size_t count = 0;
    char *groot = smg_path_join(root, "games");
    DIR *d = groot ? opendir(groot) : NULL;
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char *gdir = smg_path_join(groot, de->d_name);
            char *gjson = smg_path_join(gdir, "game.json");
            if (smg_path_is_file(gjson)) {
                yyjson_doc *gd = NULL;
                smg_err_t ge = smg_json_read_file(gjson, &gd);
                if (smg_is_ok(ge)) {
                    yyjson_val *r = yyjson_doc_get_root(gd);
                    yyjson_val *inst = yyjson_obj_get(r, "installation");
                    const char *id = smg_json_get_str(r, "id");
                    if (!id || !*id) id = de->d_name;
                    const char *st = smg_json_get_str(r, "status");
                    const char *app_name = (inst && yyjson_is_obj(inst)) ? smg_json_get_str(inst, "app_name") : NULL;
                    const char *dest = (inst && yyjson_is_obj(inst)) ? smg_json_get_str(inst, "destination") : NULL;
                    const char *setup = (inst && yyjson_is_obj(inst)) ? smg_json_get_str(inst, "setup") : NULL;
                    const char *exe = (inst && yyjson_is_obj(inst)) ? smg_json_get_str(inst, "executable") : NULL;
                    const char *rt = smg_json_get_str(r, "runtime");
                    const char *sha = (inst && yyjson_is_obj(inst)) ? smg_json_get_str(inst, "setup_sha256") : NULL;
                    uint64_t upd = smg_json_get_u64(r, "updated_at_unix_ms", 0);
                    uint64_t ver_files = (inst && yyjson_is_obj(inst)) ? smg_json_get_u64(inst, "installed_files_verified", 0) : 0;

                    char *icon = smg_path_join(gdir, "icon.png");
                    if (!smg_path_is_file(icon)) {
                        free(icon);
                        icon = NULL;
                        if (sha && *sha) {
                            char *sc_ico = smg_asprintf("%s/scans/%s/icon.png", root, sha);
                            if (smg_path_is_file(sc_ico)) {
                                icon = sc_ico;
                            } else {
                                free(sc_ico);
                            }
                        }
                    }

                    char *cover = smg_path_join(gdir, "cover.jpg");
                    if (!smg_path_is_file(cover)) {
                        free(cover);
                        cover = smg_path_join(gdir, "cover.png");
                        if (!smg_path_is_file(cover)) {
                            free(cover);
                            cover = NULL;
                        }
                    }

                    catalog_entry_t *ne = realloc(entries, (count + 1) * sizeof(*ne));
                    if (ne) {
                        entries = ne;
                        entries[count++] = (catalog_entry_t){
                            .id = smg_strdup(id),
                            .name = smg_strdup((app_name && *app_name) ? app_name : id),
                            .status = smg_strdup((st && *st) ? st : "created"),
                            .destination = dest ? smg_strdup(dest) : NULL,
                            .setup = setup ? smg_strdup(setup) : NULL,
                            .executable = exe ? smg_strdup(exe) : NULL,
                            .runtime = rt ? smg_strdup(rt) : NULL,
                            .game_dir = smg_strdup(gdir),
                            .icon = icon,
                            .cover = cover,
                            .updated_at_unix_ms = upd,
                            .verified_files = ver_files,
                            .setup_exists = (setup && smg_path_is_file(setup)),
                            .dest_exists = (dest && smg_path_is_dir(dest)),
                        };
                    } else {
                        free(icon);
                        free(cover);
                    }
                    yyjson_doc_free(gd);
                } else {
                    smg_err_free(&ge);
                }
            }
            free(gjson);
            free(gdir);
        }
        closedir(d);
    }
    free(groot);

    if (count > 1) qsort(entries, count, sizeof(*entries), catalog_cmp);

    if (json) {
        yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
        yyjson_mut_val *o = yyjson_mut_obj(doc);
        yyjson_mut_doc_set_root(doc, o);
        if (lib) yyjson_mut_obj_add_str(doc, o, "library", lib);
        else yyjson_mut_obj_add_null(doc, o, "library");
        yyjson_mut_obj_add_bool(doc, o, "library_configured", lib_configured);
        if (has_free) yyjson_mut_obj_add_uint(doc, o, "library_free_bytes", free_bytes);
        else yyjson_mut_obj_add_null(doc, o, "library_free_bytes");

        yyjson_mut_val *garr = yyjson_mut_arr(doc);
        for (size_t i = 0; i < count; i++) {
            yyjson_mut_val *go = yyjson_mut_obj(doc);
            yyjson_mut_obj_add_str(doc, go, "id", entries[i].id);
            yyjson_mut_obj_add_str(doc, go, "name", entries[i].name);
            yyjson_mut_obj_add_str(doc, go, "status", entries[i].status);
            if (entries[i].destination) yyjson_mut_obj_add_str(doc, go, "destination", entries[i].destination);
            else yyjson_mut_obj_add_null(doc, go, "destination");
            if (entries[i].setup) yyjson_mut_obj_add_str(doc, go, "setup", entries[i].setup);
            else yyjson_mut_obj_add_null(doc, go, "setup");
            if (entries[i].executable) yyjson_mut_obj_add_str(doc, go, "executable", entries[i].executable);
            else yyjson_mut_obj_add_null(doc, go, "executable");
            if (entries[i].runtime) yyjson_mut_obj_add_str(doc, go, "runtime", entries[i].runtime);
            else yyjson_mut_obj_add_null(doc, go, "runtime");
            if (entries[i].game_dir) yyjson_mut_obj_add_str(doc, go, "game_dir", entries[i].game_dir);
            else yyjson_mut_obj_add_null(doc, go, "game_dir");
            if (entries[i].icon) yyjson_mut_obj_add_str(doc, go, "icon", entries[i].icon);
            else yyjson_mut_obj_add_null(doc, go, "icon");
            if (entries[i].cover) yyjson_mut_obj_add_str(doc, go, "cover", entries[i].cover);
            else yyjson_mut_obj_add_null(doc, go, "cover");
            yyjson_mut_obj_add_uint(doc, go, "updated_at_unix_ms", entries[i].updated_at_unix_ms);
            yyjson_mut_obj_add_uint(doc, go, "verified_files", entries[i].verified_files);
            yyjson_mut_obj_add_bool(doc, go, "setup_exists", entries[i].setup_exists);
            yyjson_mut_obj_add_bool(doc, go, "dest_exists", entries[i].dest_exists);
            yyjson_mut_arr_append(garr, go);
        }
        yyjson_mut_obj_add_val(doc, o, "games", garr);

        char *s = yyjson_mut_write(doc, YYJSON_WRITE_PRETTY_TWO_SPACES, NULL);
        if (s) { puts(s); free(s); }
        yyjson_mut_doc_free(doc);
    } else {
        printf("Biblioteca (%s): %s\n",
               lib_configured ? "configurada" : "por defecto",
               lib ? lib : "(sin configurar)");
        for (size_t i = 0; i < count; i++) {
            printf("  %-28s  %-14s  %s\n",
                   entries[i].name, entries[i].status,
                   entries[i].destination ? entries[i].destination : "");
        }
    }

    for (size_t i = 0; i < count; i++) catalog_entry_free(&entries[i]);
    free(entries);
    free(lib);
    free(root);
    return SMG_OK;
}

smg_err_t smg_plan_cli(const char *setup_path) {
    char *canon = smg_canonicalize(setup_path);
    if (!canon) return smg_err_io("resolver instalador", setup_path, errno);

    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) { free(canon); return err; }

    smg_inno_t inno;
    bool has_inno = false;
    smg_err_t ierr = smg_inno_open(canon, &inno);
    if (smg_is_ok(ierr)) has_inno = true;
    else smg_err_free(&ierr);

    char *src_dir = smg_path_parent(canon);
    const char *app_name = (has_inno && inno.app_name && *inno.app_name) ? inno.app_name : NULL;
    char *id = slugify(app_name ? app_name : (src_dir ? smg_path_basename(src_dir) : "juego"));
    char *lib = read_library_dir(root);
    const char *home = getenv("HOME");
    char *base = lib ? smg_strdup(lib) : ((home && home[0] == '/') ? smg_path_join(home, "Juegos") : NULL);
    char *dest = base ? smg_path_join(base, id) : NULL;
    free(base);

    uint64_t free_bytes = 0;
    bool has_free = dest && smg_available_space(dest, &free_bytes);

    /* Check if already installed */
    bool installed = false;
    char *gj = smg_asprintf("%s/games/%s/game.json", root, id);
    if (smg_path_is_file(gj)) {
        yyjson_doc *gd = NULL;
        smg_err_t ge = smg_json_read_file(gj, &gd);
        if (smg_is_ok(ge)) {
            const char *st = smg_json_get_str(yyjson_doc_get_root(gd), "status");
            installed = (st && strcmp(st, "installed") == 0);
            yyjson_doc_free(gd);
        } else smg_err_free(&ge);
    }
    free(gj);

    /* Collect *.bin in setup's parent */
    typedef struct { char *name; uint64_t bytes; bool optional; } bin_sz_t;
    bin_sz_t *bins = NULL;
    size_t bin_cnt = 0;
    uint64_t bins_bytes = 0;
    if (src_dir) {
        DIR *d = opendir(src_dir);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (!smg_str_ends_ci(de->d_name, ".bin")) continue;
                char *bp = smg_path_join(src_dir, de->d_name);
                struct stat st;
                if (stat(bp, &st) == 0 && S_ISREG(st.st_mode)) {
                    bin_sz_t *nb = realloc(bins, (bin_cnt + 1) * sizeof(*nb));
                    if (nb) {
                        bins = nb;
                        bool opt = smg_str_contains_ci(de->d_name, "optional");
                        bins[bin_cnt++] = (bin_sz_t){ .name = smg_strdup(de->d_name), .bytes = (uint64_t)st.st_size, .optional = opt };
                        if (!opt) bins_bytes += (uint64_t)st.st_size;
                    }
                }
                free(bp);
            }
            closedir(d);
        }
    }

    /* Components & Prerequisites & Own installer check */
    smg_comp_info_t *comps = NULL;
    size_t comp_cnt = 0;
    smg_pkg_id_t prereqs[3];
    size_t prereq_cnt = 0;
    bool own_inst = false;
    if (has_inno) {
        smg_scan_analyse_components(&inno, &comps, &comp_cnt);
        smg_scan_report_t tmp_rep;
        memset(&tmp_rep, 0, sizeof(tmp_rep));
        tmp_rep.components = comps;
        tmp_rep.component_count = comp_cnt;
        prereq_cnt = smg_prereq_detect_from_report(&tmp_rep, prereqs);
        if (inno.compiled_code_len > 0 && smg_unarc_exe_size() > 0) {
            smg_ps_analysis_t ps;
            smg_err_t pe = smg_ps_analyse(inno.compiled_code, inno.compiled_code_len, &ps);
            if (smg_is_ok(pe)) {
                own_inst = ps.archives.len > 0;
                smg_ps_analysis_free(&ps);
            } else smg_err_free(&pe);
        }
    }

    /* Artwork icon or wizard cover (single mmap for SHA-NI + PE icon extraction!) */
    char sha[65] = {0};
    char *icon_out = NULL;
    {
        int sfd = open(canon, O_RDONLY | O_CLOEXEC);
        if (sfd >= 0) {
            struct stat sst;
            if (fstat(sfd, &sst) == 0 && sst.st_size > 0 && (uint64_t)sst.st_size <= (64ULL << 20)) {
                size_t mlen = (size_t)sst.st_size;
                void *m = mmap(NULL, mlen, PROT_READ, MAP_PRIVATE, sfd, 0);
                if (m != MAP_FAILED) {
                    smg_sha256_t sctx;
                    uint8_t dig[32];
                    smg_sha256_init(&sctx);
                    smg_sha256_update(&sctx, m, mlen);
                    smg_sha256_final(&sctx, dig);
                    smg_sha256_hex(dig, sha);

                    smg_buf_t ico, png;
                    if (smg_pe_extract_ico((const uint8_t *)m, mlen, &ico)) {
                        if (smg_ico_largest_png(ico.data, ico.len, &png)) {
                            char *ip = smg_asprintf("%s/scans/%s/icon.png", root, sha);
                            smg_err_t we = smg_atomic_write(ip, png.data, png.len, 0644);
                            if (smg_is_ok(we)) icon_out = ip; else { free(ip); smg_err_free(&we); }
                            smg_buf_free(&png);
                        }
                        smg_buf_free(&ico);
                    }
                    munmap(m, mlen);
                }
            } else {
                smg_err_t he = smg_sha256_file(canon, sha);
                smg_err_free(&he);
            }
            close(sfd);
        }
        if (sha[0] && !icon_out && has_inno && inno.wizard_image0 && inno.wizard_image0_len > 0 && src_dir) {
            char *fg_md5 = smg_path_join(src_dir, "MD5/fitgirl-bins.md5");
            if (smg_path_is_file(fg_md5)) {
                char *cp = smg_asprintf("%s/scans/%s/cover", root, sha);
                smg_err_t we = smg_atomic_write(cp, inno.wizard_image0, inno.wizard_image0_len, 0644);
                if (smg_is_ok(we)) icon_out = cp; else { free(cp); smg_err_free(&we); }
            }
            free(fg_md5);
        }
    }

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *o = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, o);
    yyjson_mut_obj_add_str(doc, o, "setup", canon);
    yyjson_mut_obj_add_str(doc, o, "installer", has_inno ? "inno" : "unknown");
    if (app_name) yyjson_mut_obj_add_str(doc, o, "app_name", app_name); else yyjson_mut_obj_add_null(doc, o, "app_name");
    yyjson_mut_obj_add_str(doc, o, "id", id);
    if (lib) yyjson_mut_obj_add_str(doc, o, "library", lib); else yyjson_mut_obj_add_null(doc, o, "library");
    if (dest) yyjson_mut_obj_add_str(doc, o, "dest", dest); else yyjson_mut_obj_add_null(doc, o, "dest");

    yyjson_mut_val *barr = yyjson_mut_arr(doc);
    for (size_t i = 0; i < bin_cnt; i++) {
        yyjson_mut_val *bo = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_str(doc, bo, "name", bins[i].name);
        yyjson_mut_obj_add_uint(doc, bo, "bytes", bins[i].bytes);
        yyjson_mut_obj_add_bool(doc, bo, "optional", bins[i].optional);
        yyjson_mut_arr_append(barr, bo);
    }
    yyjson_mut_obj_add_val(doc, o, "bins", barr);
    yyjson_mut_obj_add_uint(doc, o, "bins_bytes", bins_bytes);
    if (has_free) yyjson_mut_obj_add_uint(doc, o, "free_bytes", free_bytes); else yyjson_mut_obj_add_null(doc, o, "free_bytes");
    yyjson_mut_obj_add_bool(doc, o, "installed", installed);

    yyjson_mut_val *carr = yyjson_mut_arr(doc);
    for (size_t i = 0; i < comp_cnt; i++) {
        yyjson_mut_val *co = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_str(doc, co, "name", comps[i].name);
        yyjson_mut_obj_add_str(doc, co, "description", comps[i].description);
        yyjson_mut_obj_add_bool(doc, co, "default", comps[i].is_default);
        yyjson_mut_obj_add_bool(doc, co, "fixed", comps[i].fixed);
        yyjson_mut_obj_add_bool(doc, co, "redist", comps[i].redist);
        yyjson_mut_arr_append(carr, co);
    }
    yyjson_mut_obj_add_val(doc, o, "components", carr);
    yyjson_mut_obj_add_bool(doc, o, "own_installer", own_inst);
    if (icon_out) yyjson_mut_obj_add_str(doc, o, "icon", icon_out); else yyjson_mut_obj_add_null(doc, o, "icon");

    yyjson_mut_val *parr = yyjson_mut_arr(doc);
    for (size_t i = 0; i < prereq_cnt; i++) {
        const smg_pkg_spec_t *sp = smg_prereq_spec(prereqs[i]);
        yyjson_mut_val *po = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_str(doc, po, "id", sp->slug);
        yyjson_mut_obj_add_str(doc, po, "name", sp->name);
        yyjson_mut_obj_add_str(doc, po, "version", sp->version);
        yyjson_mut_arr_append(parr, po);
    }
    yyjson_mut_obj_add_val(doc, o, "prerequisites", parr);

    err = smg_json_print_stdout(doc, false);
    yyjson_mut_doc_free(doc);

    for (size_t i = 0; i < bin_cnt; i++) free(bins[i].name);
    free(bins);
    for (size_t i = 0; i < comp_cnt; i++) { free(comps[i].name); free(comps[i].description); }
    free(comps);
    if (has_inno) smg_inno_free(&inno);
    free(icon_out); free(dest); free(lib); free(id); free(src_dir); free(root); free(canon);
    return err;
}

/* =========================================================================
 * Installed file verification (_Redist/fitgirl.md5) & game exe discovery
 * ========================================================================= */
typedef struct {
    char    *rel;
    char    *path;
    char     expected[33];
    uint64_t size;
} inst_md5_t;

static int cmp_inst_md5_desc(const void *a, const void *b) {
    const inst_md5_t *ia = a, *ib = b;
    return (ib->size > ia->size) - (ib->size < ia->size);
}

typedef struct {
    const inst_md5_t    *items;
    size_t               count;
    size_t               workers;
    _Atomic size_t       next_idx;
    _Atomic size_t       bad_count;
    pthread_mutex_t      mu;
    char                *first_bad;
    smg_byte_progress_t *bp;
} inst_md5_pool_t;

static void inst_md5_record_bad(inst_md5_pool_t *p, const char *rel) {
    atomic_fetch_add(&p->bad_count, 1);
    pthread_mutex_lock(&p->mu);
    if (!p->first_bad) p->first_bad = smg_strdup(rel);
    pthread_mutex_unlock(&p->mu);
}

static void *inst_md5_worker(void *arg) {
    inst_md5_pool_t *p = arg;
    const smg_cpu_caps_t *caps = smg_cpu_caps();
    /* Use 4-way AVX2 whenever there are >= 3 files per worker and no giant head file
     * (scales across both 2-core and 28-core hosts!). On giant .pak files, 1 core/file
     * unrolled scalar ASM maximizes single-stream IPC. */
    bool has_giant = (p->count > 0 && p->items[0].size >= (512ULL << 20));
    const bool use_avx = !caps->simd_disabled && caps->avx2 && !has_giant &&
                         p->count >= p->workers * 3 && p->count >= 4;

    if (!use_avx) {
        uint8_t *buf = malloc(262144);
        if (!buf) return NULL;
        for (;;) {
            size_t i = atomic_fetch_add(&p->next_idx, 1);
            if (i >= p->count) break;
            const inst_md5_t *it = &p->items[i];
            int fd = open(it->path, O_RDONLY | O_CLOEXEC);
            bool ok = false;
            if (fd >= 0) {
                posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL | POSIX_FADV_NOREUSE);
                smg_md5_t ctx;
                smg_md5_init(&ctx);
                uint64_t acc = 0;
                bool rd_ok = true;
                for (;;) {
                    ssize_t r = read(fd, buf, 262144);
                    if (r < 0) { if (errno == EINTR) continue; rd_ok = false; break; }
                    if (r == 0) break;
                    smg_md5_update(&ctx, buf, (size_t)r);
                    if (p->bp && p->bp->enabled) {
                        acc += (uint64_t)r;
                        if (acc >= (8ULL << 20)) { smg_byte_progress_add(p->bp, acc, false); acc = 0; }
                    }
                }
                if (p->bp && p->bp->enabled && acc > 0) smg_byte_progress_add(p->bp, acc, false);
                close(fd);
                if (rd_ok) {
                    uint8_t dig[16]; char hex[33];
                    smg_md5_final(&ctx, dig);
                    smg_md5_hex(dig, hex);
                    ok = (strcasecmp(hex, it->expected) == 0);
                }
            }
            if (!ok) inst_md5_record_bad(p, it->rel);
        }
        free(buf);
        return NULL;
    }

    /* 4-way AVX2 multi-buffer worker: hashes 4 installed files simultaneously per core */
    const size_t CHUNK_BLOCKS = 2048; /* 128 KiB per lane (512 KiB/thread, L2-resident) */
    const size_t CHUNK_BYTES = CHUNK_BLOCKS * 64;
    int fds[4] = { -1, -1, -1, -1 };
    smg_md5_t ctxs[4];
    uint8_t *bufs[4] = { NULL, NULL, NULL, NULL };
    size_t lane_idx[4] = { 0 };
    bool lane_active[4] = { false, false, false, false };

    for (int l = 0; l < 4; l++) {
        bufs[l] = malloc(CHUNK_BYTES);
        if (!bufs[l]) {
            for (int k = 0; k < l; k++) free(bufs[k]);
            return NULL;
        }
    }

    uint64_t bp_acc = 0;
    for (;;) {
        size_t active_cnt = 0;
        int active_lanes[4];
        for (int l = 0; l < 4; l++) {
            while (!lane_active[l]) {
                size_t ti = atomic_fetch_add(&p->next_idx, 1);
                if (ti >= p->count) break;
                int fd = open(p->items[ti].path, O_RDONLY | O_CLOEXEC);
                if (fd < 0) {
                    inst_md5_record_bad(p, p->items[ti].rel);
                    continue;
                }
                posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL | POSIX_FADV_NOREUSE);
                fds[l] = fd;
                smg_md5_init(&ctxs[l]);
                lane_idx[l] = ti;
                lane_active[l] = true;
            }
            if (lane_active[l]) active_lanes[active_cnt++] = l;
        }
        if (active_cnt == 0) break;

        size_t got[4] = { 0 };
        bool rd_ok[4] = { true, true, true, true };
        size_t min_blocks = CHUNK_BLOCKS;
        for (size_t ai = 0; ai < active_cnt; ai++) {
            int l = active_lanes[ai];
            size_t n = 0;
            while (n < CHUNK_BYTES) {
                ssize_t r = read(fds[l], bufs[l] + n, CHUNK_BYTES - n);
                if (r < 0) {
                    if (errno == EINTR) continue;
                    rd_ok[l] = false;
                    break;
                }
                if (r == 0) break;
                n += (size_t)r;
            }
            got[l] = n;
            size_t blks = rd_ok[l] ? (n / 64) : 0;
            if (blks < min_blocks) min_blocks = blks;
        }

        if (active_cnt >= 2 && min_blocks > 0) {
            uint32_t st4[4][4];
            const uint8_t *ptrs[4];
            for (int k = 0; k < 4; k++) {
                int src_l = active_lanes[(size_t)k < active_cnt ? (size_t)k : 0];
                st4[0][k] = ctxs[src_l].state[0]; st4[1][k] = ctxs[src_l].state[1];
                st4[2][k] = ctxs[src_l].state[2]; st4[3][k] = ctxs[src_l].state[3];
                ptrs[k] = bufs[src_l];
            }
            smg_md5_4way_blocks(st4, ptrs, min_blocks);
            size_t adv = min_blocks * 64;
            for (size_t ai = 0; ai < active_cnt; ai++) {
                int l = active_lanes[ai];
                ctxs[l].state[0] = st4[0][ai]; ctxs[l].state[1] = st4[1][ai];
                ctxs[l].state[2] = st4[2][ai]; ctxs[l].state[3] = st4[3][ai];
                ctxs[l].total_len += adv;
                if (rd_ok[l] && got[l] > adv) smg_md5_update(&ctxs[l], bufs[l] + adv, got[l] - adv);
                bp_acc += got[l];
            }
        } else {
            for (size_t ai = 0; ai < active_cnt; ai++) {
                int l = active_lanes[ai];
                if (rd_ok[l] && got[l] > 0) smg_md5_update(&ctxs[l], bufs[l], got[l]);
                bp_acc += got[l];
            }
        }

        if (p->bp && p->bp->enabled && bp_acc >= (8ULL << 20)) {
            smg_byte_progress_add(p->bp, bp_acc, false);
            bp_acc = 0;
        }

        for (size_t ai = 0; ai < active_cnt; ai++) {
            int l = active_lanes[ai];
            if (!rd_ok[l] || got[l] < CHUNK_BYTES) {
                close(fds[l]);
                fds[l] = -1;
                lane_active[l] = false;
                bool ok = false;
                if (rd_ok[l]) {
                    uint8_t dig[16]; char hex[33];
                    smg_md5_final(&ctxs[l], dig);
                    smg_md5_hex(dig, hex);
                    ok = (strcasecmp(hex, p->items[lane_idx[l]].expected) == 0);
                }
                if (!ok) inst_md5_record_bad(p, p->items[lane_idx[l]].rel);
            }
        }
    }
    if (p->bp && p->bp->enabled && bp_acc > 0) smg_byte_progress_add(p->bp, bp_acc, false);
    for (int l = 0; l < 4; l++) {
        if (fds[l] >= 0) close(fds[l]);
        free(bufs[l]);
    }
    return NULL;
}

static smg_err_t verify_installed_md5(const char *dest, smg_progress_t *prog, bool *out_has_manifest, size_t *out_verified) {
    *out_has_manifest = false;
    *out_verified = 0;
    char *rdir = smg_path_join(dest, "_Redist");
    char *mpath = smg_path_join(rdir, "fitgirl.md5");
    if (!smg_path_is_file(mpath)) { free(rdir); free(mpath); return SMG_OK; }
    *out_has_manifest = true;

    smg_buf_t mb;
    smg_err_t err = smg_read_file_cap(mpath, 8ULL << 20, &mb);
    free(mpath);
    if (!smg_is_ok(err)) { free(rdir); return err; }

    char *dest_canon = smg_canonicalize(dest);
    inst_md5_t *items = NULL;
    size_t cnt = 0;
    uint64_t total_bytes = 0;

    const char *p = (const char *)mb.data;
    if (mb.len >= 3 && mb.data[0] == 0xEF && mb.data[1] == 0xBB && mb.data[2] == 0xBF) p += 3;

    while (*p && smg_is_ok(err)) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char *ln = smg_strndup(p, len);
        char *tr = smg_str_trim_dup(ln);
        free(ln);
        if (tr && tr[0] != '\0' && tr[0] != ';') {
            char *sp = tr;
            while (*sp && !isspace((unsigned char)*sp)) sp++;
            if (!*sp) {
                err = smg_err_new(48, "fitgirl.md5 instalado con una línea inválida");
            } else {
                *sp = '\0';
                const char *hash = tr;
                const char *rest = sp + 1;
                while (*rest && isspace((unsigned char)*rest)) rest++;
                while (*rest == '*') rest++;
                if (!smg_is_hex_len(hash, 32) || !*rest) {
                    err = smg_err_new(48, "fitgirl.md5 instalado con una línea inválida");
                } else {
                    char *norm = smg_strdup(rest);
                    for (char *c = norm; *c; c++) if (*c == '\\') *c = '/';
                    char *joined = smg_path_join(rdir, norm);
                    errno = 0;
                    char *resolved = smg_canonicalize(joined);
                    int rerr = errno;
                    free(joined);
                    if (!resolved) {
                        err = smg_err_new(48, (rerr == ENOENT)
                            ? "archivo instalado faltante según fitgirl.md5: %s"
                            : "no se pudo resolver archivo del manifiesto: %s", norm);
                    } else if (!dest_canon || !smg_path_has_prefix(resolved, dest_canon)) {
                        free(resolved);
                        err = smg_err_new(48, "manifiesto apunta fuera del juego: %s", norm);
                    } else {
                        struct stat st;
                        uint64_t fsz = (stat(resolved, &st) == 0) ? (uint64_t)st.st_size : 0;
                        inst_md5_t *ni = realloc(items, (cnt + 1) * sizeof(*ni));
                        if (ni) {
                            items = ni;
                            items[cnt].rel = smg_strdup(norm);
                            items[cnt].path = resolved;
                            memcpy(items[cnt].expected, hash, 33);
                            items[cnt].size = fsz;
                            total_bytes += fsz;
                            cnt++;
                        } else free(resolved);
                    }
                    free(norm);
                }
            }
        }
        free(tr);
        if (!nl) break;
        p = nl + 1;
    }
    smg_buf_free(&mb);
    free(dest_canon);
    free(rdir);

    if (smg_is_ok(err) && cnt == 0) {
        err = smg_err_new(48, "fitgirl.md5 instalado vacío");
    }

    if (smg_is_ok(err)) {
        if (cnt > 1) qsort(items, cnt, sizeof(*items), cmp_inst_md5_desc);
        smg_byte_progress_t bp;
        smg_byte_progress_init(&bp, prog && prog->json_enabled, 4, total_bytes);

        smg_resources_t res = smg_resources_detect();
        size_t workers = smg_workers_for_items(&res, cnt);
        inst_md5_pool_t pool;
        memset(&pool, 0, sizeof(pool));
        pool.items = items;
        pool.count = cnt;
        pool.workers = workers;
        pool.bp = &bp;
        pthread_mutex_init(&pool.mu, NULL);

        if (workers <= 1) {
            inst_md5_worker(&pool);
        } else {
            pthread_t *th = calloc(workers, sizeof(pthread_t));
            for (size_t i = 0; i < workers; i++) pthread_create(&th[i], NULL, inst_md5_worker, &pool);
            for (size_t i = 0; i < workers; i++) pthread_join(th[i], NULL);
            free(th);
        }
        smg_byte_progress_add(&bp, 0, true);
        size_t bad = atomic_load(&pool.bad_count);
        if (bad > 0) {
            err = smg_err_new(48, "%zu de %zu archivos instalados no coinciden con fitgirl.md5; primero: %s",
                              bad, cnt, pool.first_bad ? pool.first_bad : "?");
        } else {
            *out_verified = cnt;
        }
        free(pool.first_bad);
        pthread_mutex_destroy(&pool.mu);
    }

    for (size_t i = 0; i < cnt; i++) { free(items[i].rel); free(items[i].path); }
    free(items);
    return err;
}

typedef struct { char *path; uint64_t size; } exe_cand_t;

static void find_exe_walk(const char *dir, exe_cand_t **cands, size_t *cnt) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char *p = smg_path_join(dir, de->d_name);
        struct stat st;
        if (lstat(p, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                if (!smg_str_eq_ci(de->d_name, "_redist") &&
                    !smg_str_eq_ci(de->d_name, "installers") &&
                    !smg_str_eq_ci(de->d_name, "temp-fitgirl") &&
                    !smg_str_eq_ci(de->d_name, "_commonredist") &&
                    !smg_str_eq_ci(de->d_name, "redist")) {
                    find_exe_walk(p, cands, cnt);
                }
            } else if (S_ISREG(st.st_mode) && smg_str_ends_ci(de->d_name, ".exe")) {
                if (!smg_str_starts_ci(de->d_name, "unins") &&
                    !smg_str_contains_ci(de->d_name, "redist") &&
                    !smg_str_contains_ci(de->d_name, "setup") &&
                    !smg_str_contains_ci(de->d_name, "crash") &&
                    !smg_str_eq_ci(de->d_name, "gamelaunchhelper.exe")) {
                    exe_cand_t *nc = realloc(*cands, (*cnt + 1) * sizeof(*nc));
                    if (nc) {
                        *cands = nc;
                        (*cands)[(*cnt)++] = (exe_cand_t){ .path = smg_strdup(p), .size = (uint64_t)st.st_size };
                    }
                }
            }
        }
        free(p);
    }
    closedir(d);
}

static smg_err_t pick_executable(const char *root_dir, const smg_scan_report_t *rep,
                                 const char *explicit_exe, char **out_exe) {
    *out_exe = NULL;
    char *root_canon = smg_canonicalize(root_dir);
    if (!root_canon) return smg_err_io("resolver destino", root_dir, errno);

    char *chosen = NULL;
    if (explicit_exe && *explicit_exe) {
        if (explicit_exe[0] == '/' || strstr(explicit_exe, "..")) {
            free(root_canon);
            return smg_err_new(47, "--exe debe ser una ruta relativa sin ..");
        }
        chosen = smg_path_join(root_canon, explicit_exe);
    } else {
        /* Try Inno run_entry where skip_if_silent && !shell_execute && starts with {app}\ */
        for (size_t i = 0; i < rep->run_count; i++) {
            const smg_run_info_t *ri = &rep->run_entries[i];
            if (ri->skip_if_silent && !ri->shell_execute && smg_str_starts_ci(ri->program, "{app}\\")) {
                char *rel = smg_strdup(ri->program + 6);
                for (char *c = rel; *c; c++) if (*c == '\\') *c = '/';
                char *cand = smg_path_join(root_canon, rel);
                free(rel);
                if (smg_path_is_file(cand)) { chosen = cand; break; }
                free(cand);
            }
        }
        if (!chosen) {
            exe_cand_t *cands = NULL;
            size_t cnt = 0;
            find_exe_walk(root_canon, &cands, &cnt);
            if (cnt == 0) {
                free(root_canon);
                return smg_err_new(47, "no hay ningún ejecutable de juego en la instalación; indica uno con --exe ruta/relativa.exe");
            }
            size_t best = 0;
            for (size_t i = 1; i < cnt; i++) {
                if (cands[i].size > cands[best].size) best = i;
            }
            chosen = smg_strdup(cands[best].path);
            if (cnt > 1) {
                const char *rel = chosen + strlen(root_canon);
                while (*rel == '/') rel++;
                printf("      %zu ejecutables posibles; se usa el más grande: %s (cámbialo con --exe)\n", cnt, rel);
            }
            for (size_t i = 0; i < cnt; i++) free(cands[i].path);
            free(cands);
        }
    }

    char *exe_canon = smg_canonicalize(chosen);
    free(chosen);
    if (!exe_canon || !smg_path_has_prefix(exe_canon, root_canon) || !smg_path_is_file(exe_canon)) {
        free(exe_canon);
        free(root_canon);
        return smg_err_new(47, "ejecutable fuera del destino o inexistente");
    }
    free(root_canon);
    *out_exe = exe_canon;
    return SMG_OK;
}

static bool has_fitgirl_bins(const char *setup_dir) {
    char *m = smg_path_join(setup_dir, "MD5/fitgirl-bins.md5");
    if (smg_path_is_file(m)) { free(m); return true; }
    free(m);
    DIR *d = opendir(setup_dir);
    if (!d) return false;
    bool found = false;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (smg_str_starts_ci(de->d_name, "fg-") && smg_str_ends_ci(de->d_name, ".bin")) {
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

static char *resolve_dest_path(const char *raw_dir, smg_err_t *err) {
    if (!raw_dir || raw_dir[0] != '/') {
        *err = smg_err_new(44, "--dir debe ser absoluto");
        return NULL;
    }
    /* Reject ".." component */
    const char *p = raw_dir;
    while (*p) {
        while (*p == '/') p++;
        const char *sl = strchr(p, '/');
        size_t len = sl ? (size_t)(sl - p) : strlen(p);
        if (len == 2 && p[0] == '.' && p[1] == '.') {
            *err = smg_err_new(44, "--dir no admite ..");
            return NULL;
        }
        if (!sl) break;
        p = sl + 1;
    }
    /* Canonicalize deepest existing ancestor */
    char *cur = smg_strdup(raw_dir);
    smg_strvec_t tail;
    smg_strvec_init(&tail);
    while (cur && !smg_path_exists(cur)) {
        smg_strvec_push_dup(&tail, smg_path_basename(cur));
        char *par = smg_path_parent(cur);
        free(cur);
        cur = par;
    }
    char *canon = cur ? smg_canonicalize(cur) : NULL;
    free(cur);
    if (!canon) {
        smg_strvec_free(&tail);
        *err = smg_err_new(44, "destino inválido");
        return NULL;
    }
    for (size_t i = tail.len; i > 0; i--) {
        char *next = smg_path_join(canon, tail.items[i - 1]);
        free(canon);
        canon = next;
    }
    smg_strvec_free(&tail);
    return canon;
}

/* Parallel thread helpers for steps [1/6] & [2/6] */
typedef struct {
    const char          *setup;
    bool                 has_bins;
    smg_byte_progress_t *bp;
    smg_err_t            err;
    uint64_t             ms;
} thr_verify_t;

static void *verify_thread_fn(void *arg) {
    thr_verify_t *t = arg;
    uint64_t t0 = smg_now_mono_ms();
    if (t->has_bins) {
        smg_inspect_report_t ir;
        t->err = smg_inspect_collect(t->setup, true, t->bp, &ir);
        smg_inspect_report_free(&ir);
    }
    t->ms = smg_now_mono_ms() - t0;
    return NULL;
}

typedef struct {
    const char        *setup;
    const char        *work_dir;
    bool               native;
    uint64_t           timeout_s;
    uint64_t           memory_limit;
    smg_scan_report_t  rep;
    smg_err_t          err;
} thr_scan_t;

static void *scan_thread_fn(void *arg) {
    thr_scan_t *t = arg;
    if (t->native) {
        t->err = smg_native_analyse(t->setup, t->work_dir, t->timeout_s, t->memory_limit, &t->rep);
    } else {
        t->err = smg_scan_collect_in(t->setup, false, t->work_dir, &t->rep);
    }
    return NULL;
}

static yyjson_mut_val *build_recipe_obj(yyjson_mut_doc *doc,
                                        const char *mode,
                                        const char *components,
                                        const smg_pkg_id_t *prereqs, size_t prereq_cnt,
                                        const smg_scan_report_t *rep,
                                        const char *scan_report_path,
                                        const char *dest,
                                        const smg_strvec_t *args,
                                        const char *runtime,
                                        const char *log_path,
                                        const char *inno_log,
                                        const char *disp_str,
                                        uint64_t mem_limit,
                                        bool files_ready,
                                        const char *exe,
                                        const char *exe_sha,
                                        bool has_verified, size_t verified_cnt,
                                        const smg_prereq_receipt_t *receipts, size_t rcnt,
                                        uint64_t install_secs,
                                        const smg_progress_t *prog) {
    yyjson_mut_val *o = yyjson_mut_obj(doc);
    yyjson_mut_obj_add_uint(doc, o, "schema_version", 2);
    if (components && *components) yyjson_mut_obj_add_str(doc, o, "components", components);
    else yyjson_mut_obj_add_null(doc, o, "components");

    yyjson_mut_val *pids = yyjson_mut_arr(doc);
    for (size_t i = 0; i < prereq_cnt; i++) yyjson_mut_arr_add_str(doc, pids, smg_prereq_spec(prereqs[i])->slug);
    yyjson_mut_obj_add_val(doc, o, "prerequisite_ids", pids);

    yyjson_mut_obj_add_str(doc, o, "mode", mode);
    if (rep->app_name) yyjson_mut_obj_add_str(doc, o, "app_name", rep->app_name);
    else yyjson_mut_obj_add_null(doc, o, "app_name");
    yyjson_mut_obj_add_str(doc, o, "setup", rep->setup);
    yyjson_mut_obj_add_str(doc, o, "setup_sha256", rep->setup_sha256);
    yyjson_mut_obj_add_str(doc, o, "scan_verdict", smg_verdict_json_str(rep->verdict));
    yyjson_mut_obj_add_str(doc, o, "scan_report", scan_report_path ? scan_report_path : "");
    yyjson_mut_obj_add_str(doc, o, "destination", dest);

    yyjson_mut_val *aa = yyjson_mut_arr(doc);
    if (args) {
        for (size_t i = 0; i < args->len; i++) yyjson_mut_arr_add_str(doc, aa, args->items[i]);
    }
    yyjson_mut_obj_add_val(doc, o, "arguments", aa);
    yyjson_mut_obj_add_val(doc, o, "environment", yyjson_mut_obj(doc));
    yyjson_mut_obj_add_str(doc, o, "runtime", runtime);
    /* Only setup.exe-in-the-box writes these logs; other modes would point at missing files */
    if (log_path) yyjson_mut_obj_add_str(doc, o, "log", log_path);
    if (inno_log) yyjson_mut_obj_add_str(doc, o, "inno_log", inno_log);

    yyjson_mut_val *sb = yyjson_mut_obj(doc);
    yyjson_mut_obj_add_bool(doc, sb, "network", false);
    yyjson_mut_obj_add_str(doc, sb, "display", disp_str);
    yyjson_mut_obj_add_str(doc, sb, "home", "privado");
    yyjson_mut_obj_add_bool(doc, sb, "z_drive", false);
    yyjson_mut_obj_add_uint(doc, sb, "memory_limit_bytes", mem_limit);
    yyjson_mut_obj_add_val(doc, o, "sandbox", sb);
    yyjson_mut_obj_add_str(doc, o, "postinstall", "omitido por smg");

    if (files_ready) {
        yyjson_mut_obj_add_bool(doc, o, "files_ready", true);
        if (exe) yyjson_mut_obj_add_str(doc, o, "executable", exe);
        if (exe_sha) yyjson_mut_obj_add_str(doc, o, "executable_sha256", exe_sha);
        if (has_verified) yyjson_mut_obj_add_uint(doc, o, "installed_files_verified", (uint64_t)verified_cnt);
        else yyjson_mut_obj_add_null(doc, o, "installed_files_verified");
        yyjson_mut_obj_add_val(doc, o, "prerequisites", smg_prereq_receipts_to_json(doc, receipts, rcnt));
        yyjson_mut_obj_add_uint(doc, o, "install_seconds", install_secs);
        yyjson_mut_val *ta = yyjson_mut_arr(doc);
        if (prog) {
            for (size_t i = 0; i < prog->timing_count; i++) {
                yyjson_mut_val *to = yyjson_mut_obj(doc);
                yyjson_mut_obj_add_str(doc, to, "fase", prog->timings[i].phase);
                yyjson_mut_obj_add_real(doc, to, "segundos", prog->timings[i].seconds);
                yyjson_mut_arr_append(ta, to);
            }
        }
        yyjson_mut_obj_add_val(doc, o, "timings_s", ta);
    }
    return o;
}

/* game.json writes are serialized with the cancel watcher (install_on_abort). */
static pthread_mutex_t g_gjson_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_cancel_gjson[PATH_MAX];

static smg_err_t update_game_json_unlocked(const char *gjson, const char *status, yyjson_mut_doc *rec_doc_opt) {
    yyjson_doc *prev = NULL;
    smg_err_t err = smg_json_read_file(gjson, &prev);
    if (!smg_is_ok(err)) return err;

    yyjson_mut_doc *mdoc = yyjson_doc_mut_copy(prev, NULL);
    yyjson_doc_free(prev);
    yyjson_mut_val *root = yyjson_mut_doc_get_root(mdoc);

    yyjson_mut_obj_replace(root, yyjson_mut_str(mdoc, "status"), yyjson_mut_str(mdoc, status));
    yyjson_mut_obj_replace(root, yyjson_mut_str(mdoc, "updated_at_unix_ms"), yyjson_mut_uint(mdoc, smg_now_unix_ms()));
    if (rec_doc_opt) {
        yyjson_mut_val *copy = yyjson_mut_val_mut_copy(mdoc, yyjson_mut_doc_get_root(rec_doc_opt));
        if (!yyjson_mut_obj_replace(root, yyjson_mut_str(mdoc, "installation"), copy)) {
            yyjson_mut_obj_add_val(mdoc, root, "installation", copy);
        }
    }
    err = smg_json_write_file(gjson, mdoc, true);
    yyjson_mut_doc_free(mdoc);
    return err;
}

static smg_err_t update_game_json(const char *gjson, const char *status, yyjson_mut_doc *rec_doc_opt) {
    pthread_mutex_lock(&g_gjson_mu);
    smg_err_t err = update_game_json_unlocked(gjson, status, rec_doc_opt);
    pthread_mutex_unlock(&g_gjson_mu);
    return err;
}

/* Hard cancel (outside the extraction's graceful region): a game left "installing" becomes
 * "install_failed" so the catalog offers to retry. The mutex stays held: the process exits
 * right after, so no later write can overwrite this one. */
static void install_on_abort(void) {
    pthread_mutex_lock(&g_gjson_mu);
    if (!g_cancel_gjson[0]) return;
    yyjson_doc *d = NULL;
    smg_err_t err = smg_json_read_file(g_cancel_gjson, &d);
    if (!smg_is_ok(err)) { smg_err_free(&err); return; }
    const char *st = yyjson_get_str(yyjson_obj_get(yyjson_doc_get_root(d), "status"));
    bool installing = st && strcmp(st, "installing") == 0;
    yyjson_doc_free(d);
    if (!installing) return;
    err = update_game_json_unlocked(g_cancel_gjson, "install_failed", NULL);
    smg_err_free(&err);
}

smg_err_t smg_install_execute(const smg_install_opts_t *opts) {
    smg_cancel_init(install_on_abort);
    smg_progress_t prog;
    smg_progress_init(&prog, opts->progress_json);

    char *setup_owned = NULL;
    char *runtime_owned = NULL;
    char *recipe_sha = NULL;
    bool native = opts->native;

    smg_display_t host_disp = { .kind = SMG_DISP_NONE, .num = 0 };
    if (opts->use_current_display) {
        smg_err_t derr = smg_sandbox_current_x11(&host_disp);
        if (!smg_is_ok(derr)) {
            smg_progress_error(&prog, derr.code, derr.msg);
            smg_progress_free(&prog);
            return derr;
        }
    }

    if (opts->recipe) {
        if (!opts->id) {
            smg_err_t e = smg_err_new(44, "con --recipe indica un --id nuevo para la reinstalación");
            smg_progress_error(&prog, e.code, e.msg);
            smg_progress_free(&prog);
            return e;
        }
        yyjson_doc *rdoc = NULL;
        smg_err_t rerr = smg_json_read_file(opts->recipe, &rdoc);
        if (!smg_is_ok(rerr)) {
            smg_progress_error(&prog, rerr.code, rerr.msg);
            smg_progress_free(&prog);
            return rerr;
        }
        yyjson_val *rr = yyjson_doc_get_root(rdoc);
        const char *rs = smg_json_get_str(rr, "setup");
        const char *rrt = smg_json_get_str(rr, "runtime");
        const char *rmode = smg_json_get_str(rr, "mode");
        const char *rsha = smg_json_get_str(rr, "setup_sha256");
        if (rmode && strcmp(rmode, SMG_NATIVE_MODE) == 0) {
            if (opts->use_setup || opts->components || opts->accept_risk) {
                yyjson_doc_free(rdoc);
                smg_err_t e = smg_err_new(44, "la receta nativa exige conservar el modo de extracción original");
                smg_progress_error(&prog, e.code, e.msg);
                smg_progress_free(&prog);
                return e;
            }
            native = true;
        }
        setup_owned = rs ? smg_strdup(rs) : NULL;
        runtime_owned = rrt ? smg_strdup(rrt) : NULL;
        recipe_sha = rsha ? smg_strdup(rsha) : NULL;
        yyjson_doc_free(rdoc);
        printf("Reinstalando desde la receta %s\n", opts->recipe);
    } else if (opts->setup) {
        setup_owned = smg_strdup(opts->setup);
        if (opts->runtime) runtime_owned = smg_strdup(opts->runtime);
    } else {
        smg_err_t e = smg_err_new(44, "indica el setup.exe o --recipe");
        smg_progress_error(&prog, e.code, e.msg);
        smg_progress_free(&prog);
        return e;
    }

    char *setup_canon = smg_canonicalize(setup_owned);
    if (!setup_canon) {
        smg_err_t e = smg_err_io("resolver instalador", setup_owned ? setup_owned : "", errno);
        free(setup_owned); free(runtime_owned); free(recipe_sha);
        smg_progress_error(&prog, e.code, e.msg);
        smg_progress_free(&prog);
        return e;
    }
    char *source_dir = smg_path_parent(setup_canon);
    bool has_bins = source_dir && has_fitgirl_bins(source_dir);

    if (native && has_bins) {
        smg_err_t e = smg_err_new(44, "este paquete usa archivos FitGirl externos; la extracción nativa no los admite");
        free(source_dir); free(setup_canon); free(setup_owned); free(runtime_owned); free(recipe_sha);
        smg_progress_error(&prog, e.code, e.msg);
        smg_progress_free(&prog);
        return e;
    }

    if (!native) {
        smg_inspect_report_t ir;
        smg_err_t ierr = smg_inspect_collect(setup_canon, false, NULL, &ir);
        bool is_inno = smg_is_ok(ierr) && ir.installer && strcmp(ir.installer, "inno") == 0;
        smg_inspect_report_free(&ir);
        if (!smg_is_ok(ierr)) {
            free(source_dir); free(setup_canon); free(setup_owned); free(runtime_owned); free(recipe_sha);
            smg_progress_error(&prog, ierr.code, ierr.msg);
            smg_progress_free(&prog);
            return ierr;
        }
        if (!is_inno) {
            smg_err_t e = smg_err_new(44, "por ahora install admite instaladores Inno Setup; este formato no se reconoce");
            free(source_dir); free(setup_canon); free(setup_owned); free(runtime_owned); free(recipe_sha);
            smg_progress_error(&prog, e.code, e.msg);
            smg_progress_free(&prog);
            return e;
        }
    }

    uint64_t mem_limit = opts->has_max_ram ? opts->max_ram_bytes : smg_default_install_limit();
    uint64_t t_start = smg_now_mono_ms();

    /* Steps [1/6] & [2/6] */
    if (has_bins) {
        puts("[1/6] Verificando MD5 de los .bin…");
        smg_progress_step(&prog, 1, 6, "Verificando la integridad de los archivos descargados");
    } else {
        puts("[1/6] Sin .bin FitGirl: no hay manifiesto que verificar");
        smg_progress_step(&prog, 1, 6, "Sin manifiesto de integridad que verificar");
    }

    smg_scan_report_t rep;
    memset(&rep, 0, sizeof(rep));
    bool used_cache = !native && smg_scan_cached(setup_canon, &rep);

    char *scan_work = NULL;
    smg_err_t err = SMG_OK;
    if (!used_cache) {
        char *parent_tmp = NULL;
        if (native && opts->dir) {
            char *dp = smg_path_parent(opts->dir);
            if (dp && smg_path_is_dir(dp)) parent_tmp = dp;
            else free(dp);
        }
        err = smg_mktemp_dir_in(parent_tmp ? parent_tmp : "/tmp",
                                parent_tmp ? ".smg-scan-" : "smg-scan-", &scan_work);
        free(parent_tmp);
        if (!smg_is_ok(err)) {
            free(source_dir); free(setup_canon); free(setup_owned); free(runtime_owned); free(recipe_sha);
            smg_progress_error(&prog, err.code, err.msg);
            smg_progress_free(&prog);
            return err;
        }
    }

    printf("[2/6] Analizando el instalador sin ejecutarlo%s…\n",
           used_cache ? " (análisis previo idéntico reutilizado)" : (has_bins ? " (en paralelo)" : ""));
    smg_progress_step(&prog, 2, 6, "Analizando el instalador sin ejecutarlo");

    smg_byte_progress_t bp1;
    smg_byte_progress_init(&bp1, opts->progress_json && has_bins, 1, 0);
    thr_verify_t tv = { .setup = setup_canon, .has_bins = has_bins, .bp = &bp1, .err = SMG_OK, .ms = 0 };
    thr_scan_t ts = { .setup = setup_canon, .work_dir = scan_work, .native = native,
                      .timeout_s = opts->timeout_s, .memory_limit = mem_limit, .err = SMG_OK };

    pthread_t th_v = 0, th_s = 0;
    if (has_bins) pthread_create(&th_v, NULL, verify_thread_fn, &tv);
    if (!used_cache) pthread_create(&th_s, NULL, scan_thread_fn, &ts);
    if (has_bins) pthread_join(th_v, NULL);
    if (!used_cache) pthread_join(th_s, NULL);

    if (has_bins) smg_progress_timing(&prog, "verify_downloads", tv.ms);
    if (!used_cache) rep = ts.rep;

    if (!smg_is_ok(tv.err)) {
        err = tv.err;
        smg_err_free(&ts.err);
        goto fail_early;
    }
    if (!smg_is_ok(ts.err)) {
        err = ts.err;
        goto fail_early;
    }

    /* Acquire runtime.lock */
    char *root = NULL;
    err = smg_data_root(&root);
    if (!smg_is_ok(err)) goto fail_early;
    int rt_lock = -1;
    err = smg_runtime_lock(root, &rt_lock);
    if (!smg_is_ok(err)) { free(root); goto fail_early; }

    char *scan_report_path = NULL;
    if (!used_cache) {
        smg_err_t perr = smg_scan_persist(&rep, &scan_report_path);
        smg_err_free(&perr);
    } else {
        scan_report_path = smg_asprintf("%s/scans/%s/report.json", root, rep.setup_sha256);
    }

    if (recipe_sha && strcasecmp(recipe_sha, rep.setup_sha256) != 0) {
        err = smg_err_new(44, "el SHA256 del instalador cambió desde la instalación registrada en la receta");
        goto fail_locked;
    }
    if (opts->expected_sha256 && strcasecmp(opts->expected_sha256, rep.setup_sha256) != 0) {
        err = smg_err_new(44, "el SHA256 del instalador no coincide con el esperado");
        goto fail_locked;
    }

    char *sum = smg_scan_summary(&rep);
    fputs(sum, stdout);
    fflush(stdout);
    free(sum);

    if (opts->progress_json) {
        yyjson_mut_doc *ev = yyjson_mut_doc_new(NULL);
        yyjson_mut_val *eo = yyjson_mut_obj(ev);
        yyjson_mut_doc_set_root(ev, eo);
        yyjson_mut_obj_add_str(ev, eo, "event", "scan");
        if (rep.app_name) yyjson_mut_obj_add_str(ev, eo, "app", rep.app_name); else yyjson_mut_obj_add_null(ev, eo, "app");
        yyjson_mut_obj_add_str(ev, eo, "verdict", smg_verdict_json_str(rep.verdict));
        yyjson_mut_val *fa = yyjson_mut_arr(ev);
        for (size_t i = 0; i < rep.finding_count; i++) {
            if (rep.findings[i].severity == SMG_SEV_INFO) continue;
            yyjson_mut_val *fo = yyjson_mut_obj(ev);
            yyjson_mut_obj_add_str(ev, fo, "severity", smg_severity_json_str(rep.findings[i].severity));
            yyjson_mut_obj_add_str(ev, fo, "kind", rep.findings[i].kind);
            yyjson_mut_obj_add_str(ev, fo, "detail", rep.findings[i].detail);
            yyjson_mut_arr_append(fa, fo);
        }
        yyjson_mut_obj_add_val(ev, eo, "findings", fa);
        yyjson_mut_val *co = yyjson_mut_obj(ev);
        yyjson_mut_obj_add_str(ev, co, "status", rep.clamav.status ? rep.clamav.status : "");
        yyjson_mut_obj_add_uint(ev, co, "detections", (uint64_t)rep.clamav.detections.len);
        yyjson_mut_obj_add_val(ev, eo, "clamav", co);
        yyjson_mut_val *yo = yyjson_mut_obj(ev);
        yyjson_mut_obj_add_str(ev, yo, "status", rep.yara.status ? rep.yara.status : "");
        yyjson_mut_obj_add_uint(ev, yo, "detections", (uint64_t)rep.yara.detections.len);
        yyjson_mut_obj_add_val(ev, eo, "yara", yo);
        yyjson_mut_obj_add_uint(ev, eo, "embedded", (uint64_t)rep.embedded_count);
        smg_progress_emit_doc(&prog, ev);
        yyjson_mut_doc_free(ev);
    }

    if (rep.verdict == SMG_VERDICT_ROJO && !opts->accept_risk) {
        err = smg_err_new(51, native
            ? "veredicto rojo: la instalación nativa quedó bloqueada. Revisa el informe de 'smg scan'"
            : "veredicto rojo: no se instala. Revisa 'smg scan' y, si lo aceptas, repite con --accept-risk");
        goto fail_locked;
    }

    /* Resolve ID, destination, collisions & prefix */
    char *id = opts->id ? smg_strdup(opts->id) : slugify(rep.app_name ? rep.app_name : (source_dir ? smg_path_basename(source_dir) : "juego"));
    char *gdir = NULL;
    err = smg_prefix_game_dir(root, id, &gdir);
    if (!smg_is_ok(err)) { free(id); goto fail_locked; }

    char *raw_dest = NULL;
    if (opts->dir) {
        raw_dest = smg_strdup(opts->dir);
    } else {
        char *lib = read_library_dir(root);
        if (!lib) {
            err = smg_err_new(44, "sin biblioteca configurada; usa 'smg library set /ruta/juegos' o pasa --dir");
            free(gdir); free(id); goto fail_locked;
        }
        raw_dest = smg_path_join(lib, id);
        free(lib);
    }
    char *dest = resolve_dest_path(raw_dest, &err);
    free(raw_dest);
    if (!dest) { free(gdir); free(id); goto fail_locked; }

    char *root_canon = smg_canonicalize(root);
    if (!root_canon) root_canon = smg_strdup(root);

    if (smg_path_has_prefix(dest, source_dir) || smg_path_has_prefix(source_dir, dest) ||
        smg_path_has_prefix(dest, root_canon) || smg_path_has_prefix(root_canon, dest)) {
        err = smg_err_new(44, "destino solapa descargas o store; elige una carpeta independiente");
        free(root_canon); free(dest); free(gdir); free(id); goto fail_locked;
    }
    free(root_canon);

    err = smg_mkdir_p(dest, 0755);
    if (!smg_is_ok(err)) { free(dest); free(gdir); free(id); goto fail_locked; }

    bool dest_empty = false;
    if (!smg_dir_is_empty(dest, &dest_empty, &err)) { free(dest); free(gdir); free(id); goto fail_locked; }

    /* Check existing game.json idempotency & stale rule */
    char *gjson = smg_path_join(gdir, "game.json");
    bool already_ready = false;
    char *prev_exe = NULL, *prev_exe_sha = NULL;
    if (smg_path_is_file(gjson)) {
        yyjson_doc *gd = NULL;
        err = smg_json_read_file(gjson, &gd);
        if (!smg_is_ok(err)) { free(gjson); free(dest); free(gdir); free(id); goto fail_locked; }
        yyjson_val *gr = yyjson_doc_get_root(gd);
        const char *pst = smg_json_get_str(gr, "status");
        yyjson_val *pinst = yyjson_obj_get(gr, "installation");
        if (pinst && yyjson_is_obj(pinst)) {
            const char *pdest = smg_json_get_str(pinst, "destination");
            const char *psha = smg_json_get_str(pinst, "setup_sha256");
            const char *pmode = smg_json_get_str(pinst, "mode");
            bool pfready = smg_json_get_bool(pinst, "files_ready", false);
            bool stale = pst && strcmp(pst, "install_failed") == 0 && !pfready && pdest && strcmp(pdest, dest) != 0;
            if (!stale) {
                if ((pdest && strcmp(pdest, dest) != 0) || (psha && strcmp(psha, rep.setup_sha256) != 0)) {
                    yyjson_doc_free(gd);
                    err = smg_err_new(44, "id asociado a otro destino o setup; usa otro --id");
                    free(gjson); free(dest); free(gdir); free(id); goto fail_locked;
                }
                bool prev_native = pmode && strcmp(pmode, SMG_NATIVE_MODE) == 0;
                if (prev_native != native) {
                    yyjson_doc_free(gd);
                    err = smg_err_new(44, "id asociado a otro modo de instalación; usa el modo original u otro --id");
                    free(gjson); free(dest); free(gdir); free(id); goto fail_locked;
                }
                if ((pst && strcmp(pst, "installed") == 0) || pfready) {
                    already_ready = true;
                    const char *pe = smg_json_get_str(pinst, "executable");
                    const char *pes = smg_json_get_str(pinst, "executable_sha256");
                    if (pe) prev_exe = smg_strdup(pe);
                    if (pes) prev_exe_sha = smg_strdup(pes);
                }
            }
        } else if (!dest_empty) {
            yyjson_doc_free(gd);
            err = smg_err_new(44, "destino no vacío; elige una carpeta nueva");
            free(gjson); free(dest); free(gdir); free(id); goto fail_locked;
        }
        yyjson_doc_free(gd);
    } else if (!dest_empty) {
        err = smg_err_new(44, "destino no vacío; elige una carpeta nueva");
        free(gjson); free(dest); free(gdir); free(id); goto fail_locked;
    }

    /* Prefix creation */
    smg_progress_mark(&prog, "preparar prefix");
    char *rt = NULL, *pfx = NULL;
    err = smg_prefix_create(root, id, runtime_owned, 90, &rt, &pfx);
    if (!smg_is_ok(err)) { free(prev_exe); free(prev_exe_sha); free(gjson); free(dest); free(gdir); free(id); goto fail_locked; }

    /* Detect prerequisites & default components */
    smg_pkg_id_t prereqs[3];
    size_t prereq_cnt = smg_prereq_detect_from_report(&rep, prereqs);

    char *selected_comp = NULL;
    if (opts->components) {
        selected_comp = smg_strdup(opts->components);
    } else if (rep.component_count > 0) {
        smg_buf_t sel, omit;
        smg_buf_init(&sel); smg_buf_init(&omit);
        for (size_t i = 0; i < rep.component_count; i++) {
            if ((rep.components[i].is_default || rep.components[i].fixed) && !rep.components[i].redist) {
                if (sel.len > 0) smg_buf_append_ch(&sel, ',');
                smg_buf_append_str(&sel, rep.components[i].name);
            } else if (rep.components[i].redist) {
                if (omit.len > 0) smg_buf_append_ch(&omit, ',');
                smg_buf_append_str(&omit, rep.components[i].name);
            }
        }
        if (sel.len > 0) {
            printf("      componentes: %s (omitidos: %s)\n", (const char *)sel.data,
                   omit.len > 0 ? (const char *)omit.data : "ninguno");
            selected_comp = smg_buf_detach_cstr(&sel);
        } else {
            smg_buf_free(&sel);
        }
        smg_buf_free(&omit);
    }

    /* Fast-path resume if already installed / files_ready */
    if (already_ready) {
        char got_sha[65] = {0};
        if (!prev_exe || !prev_exe_sha || !smg_path_has_prefix(prev_exe, dest) ||
            !smg_is_ok(smg_sha256_file(prev_exe, got_sha)) || strcmp(got_sha, prev_exe_sha) != 0) {
            err = smg_err_new(47, "ejecutable instalado ausente o cambiado; revisa la instalación");
        } else {
            smg_prereq_receipt_t *rcpts = NULL;
            size_t rcnt = 0;
            err = smg_prereq_install_for_game(root, gdir, rt, pfx, prereqs, prereq_cnt, false, 600, &prog, &rcpts, &rcnt);
            smg_prereq_receipts_free(rcpts, rcnt);
            if (smg_is_ok(err)) {
                err = update_game_json(gjson, "installed", NULL);
            }
            if (smg_is_ok(err)) {
                smg_strvec_t scs;
                smg_strvec_init(&scs);
                if (!opts->no_shortcut) {
                    smg_progress_step(&prog, 6, 6, "Preparando el acceso directo");
                    smg_err_t sce = smg_shortcut_create(id, &scs);
                    if (!smg_is_ok(sce)) {
                        fprintf(stderr, "smg: aviso: %s\n", sce.msg ? sce.msg : "");
                        smg_err_free(&sce);
                    }
                }
                printf("Ya instalado y con paquetes comprobados: %s\n", id);
                if (opts->progress_json) {
                    yyjson_mut_doc *ev = yyjson_mut_doc_new(NULL);
                    yyjson_mut_val *eo = yyjson_mut_obj(ev);
                    yyjson_mut_doc_set_root(ev, eo);
                    yyjson_mut_obj_add_str(ev, eo, "event", "done");
                    yyjson_mut_obj_add_str(ev, eo, "id", id);
                    yyjson_mut_obj_add_str(ev, eo, "dest", dest);
                    yyjson_mut_obj_add_bool(ev, eo, "already", true);
                    yyjson_mut_val *sa = yyjson_mut_arr(ev);
                    for (size_t i = 0; i < scs.len; i++) yyjson_mut_arr_add_str(ev, sa, scs.items[i]);
                    yyjson_mut_obj_add_val(ev, eo, "shortcuts", sa);
                    smg_progress_emit_doc(&prog, ev);
                    yyjson_mut_doc_free(ev);
                }
                smg_strvec_free(&scs);
            }
        }
        free(selected_comp); free(rt); free(pfx); free(prev_exe); free(prev_exe_sha);
        free(gjson); free(dest); free(gdir); free(id);
        goto fail_locked;
    }
    free(prev_exe); free(prev_exe_sha);

    /* Step [3/6] Extraction (3 modes: native, own FitGirl unpacker, or setup.exe in sandbox) */
    bool own_mode = !native && !opts->use_setup && smg_unpack_supported(&rep);
    const char *mode_str = native ? SMG_NATIVE_MODE
                         : (own_mode ? "smg-unarc (instalador propio, sin setup.exe)" : "setup.exe en la caja");
    const char *disp_str = native ? "ninguna" : (opts->use_current_display ? "x11-externo" : "xvfb-privado");

    char *log_dir = smg_path_join(root, "install-logs");
    smg_mkdir_p(log_dir, 0755);
    uint64_t stamp = smg_now_unix_ms();
    char *log_path = smg_asprintf("%s/%s-%llu.log", log_dir, id, (unsigned long long)stamp);
    char *inno_log = smg_asprintf("%s/%s-%llu.inno.log", log_dir, id, (unsigned long long)stamp);
    bool setup_mode = !native && !own_mode; /* the only mode that writes log_path/inno_log */
    const char *rec_log = setup_mode ? log_path : NULL;
    const char *rec_inno = setup_mode ? inno_log : NULL;
    free(log_dir);

    smg_strvec_t setup_args;
    smg_strvec_init(&setup_args);

    /* Persist initial Installing state */
    {
        yyjson_mut_doc *idoc = yyjson_mut_doc_new(NULL);
        yyjson_mut_doc_set_root(idoc, build_recipe_obj(idoc, mode_str, selected_comp, prereqs, prereq_cnt,
                                                       &rep, scan_report_path, dest, &setup_args, rt,
                                                       rec_log, rec_inno, disp_str, mem_limit,
                                                       false, NULL, NULL, false, 0, NULL, 0, 0, &prog));
        err = update_game_json(gjson, "installing", idoc);
        yyjson_mut_doc_free(idoc);
        pthread_mutex_lock(&g_gjson_mu);
        snprintf(g_cancel_gjson, sizeof(g_cancel_gjson), "%s", gjson);
        pthread_mutex_unlock(&g_gjson_mu);
    }

    smg_progress_step(&prog, 3, 6, "Desempaquetando en la caja aislada");
    uint64_t t_ext0 = smg_now_mono_ms();
    char *stage_dir = NULL;
    bool resumed_verified = false;
    bool has_manifest = false;
    size_t verified_cnt = 0;

    /* Resume fast-path: if destination already contains a complete FitGirl extraction whose
     * _Redist/fitgirl.md5 passes 100%, skip re-unpacking tens of GiB. */
    if (smg_is_ok(err) && !native && !dest_empty) {
        char *mchk = smg_path_join(dest, "_Redist/fitgirl.md5");
        if (mchk && smg_path_is_file(mchk)) {
            puts("[3/6] Destino con extracción previa detectada; comprobando manifiesto para reanudar…");
            uint64_t t_v0 = smg_now_mono_ms();
            smg_err_t verr = verify_installed_md5(dest, &prog, &has_manifest, &verified_cnt);
            if (smg_is_ok(verr) && has_manifest && verified_cnt > 0) {
                smg_progress_timing(&prog, "verify_installed", smg_now_mono_ms() - t_v0);
                printf("      %zu archivos ya extraídos y verificados; se omite re-extracción\n", verified_cnt);
                smg_progress_verified(&prog, verified_cnt);
                resumed_verified = true;
            } else {
                smg_err_free(&verr);
                has_manifest = false;
                verified_cnt = 0;
            }
        }
        free(mchk);
    }

    if (smg_is_ok(err) && !resumed_verified) {
        if (native) {
            puts("[3/6] Preparando los archivos Inno extraídos en la caja sin ejecutar setup.exe…");
            err = smg_native_stage(scan_work, &rep, dest, &stage_dir);
        } else if (own_mode) {
            printf("[3/6] Desempaquetando en la caja (sin red, sin tu HOME, pantalla privada, máx. %.1f GiB de RAM)…\n",
                   (double)mem_limit / (double)(1ULL << 30));
            smg_strvec_t tool_arcs, game_arcs;
            smg_unpack_select_archives(&rep, selected_comp, &tool_arcs, &game_arcs);
            bool eff_low_ram = opts->low_ram || mem_limit < (3ULL << 30);

            char *tools_dir = smg_path_join(gdir, "tools");
            size_t placed = 0;
            err = smg_unpack_prepare(setup_canon, &rep, tools_dir, dest, eff_low_ram, &placed);
            if (smg_is_ok(err)) {
                printf("      instalador propio de smg (el setup.exe no se ejecuta): %zu archivos del instalador, %zu archivos .bin\n",
                       placed, game_arcs.len);
            }
            char *sys_w = smg_runtime_system_wine();
            const char *use_rt = rt;
            if (sys_w && strcmp(sys_w, rt) != 0) {
                printf("      códecs con el Wine del sistema (%s)\n", sys_w);
                use_rt = sys_w;
            }
            /* Extract tool archives directly into T:\ (tools_dir) first if any */
            if (smg_is_ok(err) && tool_arcs.len > 0) {
                err = smg_unpack_extract_tools(gdir, use_rt, pfx, source_dir, dest, tools_dir,
                                               &tool_arcs, mem_limit, opts->timeout_s, &prog);
            }
            if (smg_is_ok(err)) {
                bool all_native = game_arcs.len > 0;
                for (size_t i = 0; all_native && i < game_arcs.len; i++) {
                    char *ap = smg_path_join(source_dir, game_arcs.items[i]);
                    if (!smg_archive_supports_all_blocks(ap)) all_native = false;
                    free(ap);
                }
                if (all_native) {
                    for (size_t i = 0; smg_is_ok(err) && i < game_arcs.len; i++) {
                        printf("      %s (nativo)\n", game_arcs.items[i]);
                        char *ap = smg_path_join(source_dir, game_arcs.items[i]);
                        err = smg_archive_extract_into(ap, dest, mem_limit, NULL);
                        free(ap);
                    }
                } else {
                    smg_resources_t res = smg_resources_detect();
                    size_t auto_w = smg_recommended_unpack_jobs(&res, mem_limit);
                    bool heavy_chain = false;
                    for (size_t i = 0; i < game_arcs.len; i++) {
                        char *ap = smg_path_join(source_dir, game_arcs.items[i]);
                        if (ap && smg_archive_uses_srep_magic(ap)) {
                            heavy_chain = true;
                            free(ap);
                            break;
                        }
                        free(ap);
                    }
                    if (heavy_chain) {
                        /* SREP+Magic2 chains need ~8 GiB RAM per worker to keep Magic2 fast */
                        size_t mem_w = (size_t)(mem_limit >> 33);
                        if (mem_w < 1) mem_w = 1;
                        if (mem_w > 4) mem_w = 4;
                        if (auto_w > mem_w) auto_w = mem_w;
                    }
                    size_t wanted = opts->unpack_jobs ? opts->unpack_jobs : auto_w;
                    if (wanted > game_arcs.len) wanted = game_arcs.len;
                    if (wanted > res.cpus) wanted = res.cpus;
                    if (wanted < 1) wanted = 1;
                    size_t tpw = res.cpus / wanted;
                    if (tpw < 1) tpw = 1;

                    printf("      %zu trabajadores en paralelo (cola dinámica, %zu hilos/trabajador, %zu CPU / %.1f GiB RAM detectados%s)\n",
                           wanted, tpw, res.cpus, (double)res.total_ram / (double)(1ULL << 30),
                           heavy_chain ? ", cadena pesada SREP+Magic" : "");

                    err = smg_unpack_extract_all(gdir, use_rt, pfx, source_dir, dest, tools_dir,
                                                 &game_arcs, wanted, tpw, mem_limit, opts->timeout_s, &prog);
                }
            }
            free(sys_w);
            if (smg_is_ok(err)) {
                bool installed_opt = false;
                for (size_t i = 0; i < game_arcs.len; i++) {
                    if (smg_str_contains_ci(game_arcs.items[i], "optional")) {
                        installed_opt = true;
                        break;
                    }
                }
                smg_unpack_merge_addons(dest, installed_opt);
            }
            smg_rm_rf(tools_dir);
            free(tools_dir);
            smg_strvec_free(&tool_arcs);
            smg_strvec_free(&game_arcs);
        } else {
            /* Mode C: setup.exe inside sandbox */
            printf("[3/6] Desempaquetando en la caja (sin red, sin tu HOME, pantalla privada, máx. %.1f GiB de RAM)…\n",
                   (double)mem_limit / (double)(1ULL << 30));
            smg_xvfb_t xvfb = { .pid = -1, .display_num = -1 };
            smg_display_t disp = host_disp;
            if (!opts->use_current_display) {
                err = smg_xvfb_start(&xvfb);
                if (smg_is_ok(err)) { disp.kind = SMG_DISP_PRIVATE; disp.num = xvfb.display_num; }
            }
            if (smg_is_ok(err)) {
                err = smg_sandbox_prepare_drives(pfx, dest, NULL, source_dir);
            }
            if (smg_is_ok(err)) {
                const char *folder = smg_path_basename(dest);
                const char *sname = smg_path_basename(setup_canon);
                char *smg_dir = smg_path_join(pfx, "drive_c/smg");
                smg_mkdir_p(smg_dir, 0755);
                free(smg_dir);

                smg_strvec_push_take(&setup_args, smg_asprintf("S:\\%s", sname));
                smg_strvec_push_dup(&setup_args, "/SP-");
                smg_strvec_push_dup(&setup_args, "/VERYSILENT");
                smg_strvec_push_dup(&setup_args, "/SUPPRESSMSGBOXES");
                smg_strvec_push_dup(&setup_args, "/NORESTART");
                smg_strvec_push_dup(&setup_args, "/NOCANCEL");
                smg_strvec_push_dup(&setup_args, "/NOICONS");
                smg_strvec_push_take(&setup_args, smg_asprintf("/DIR=D:\\%s", folder));
                smg_strvec_push_dup(&setup_args, "/LOG=C:\\smg\\install.log");
                if (selected_comp && *selected_comp) {
                    smg_strvec_push_take(&setup_args, smg_asprintf("/COMPONENTS=%s", selected_comp));
                }

                smg_env_kv_t envs[] = {
                    { "WINEDEBUG", "-all" },
                    { "WINEDLLOVERRIDES", "mscoree,mshtml,winemenubuilder.exe=;isdone,unarc=n,b" },
                    { "WINE_LARGE_ADDRESS_AWARE", "0" },
                };
                smg_box_spec_t spec = {
                    .game_dir = gdir,
                    .runtime = rt,
                    .prefix = pfx,
                    .setup_folder = source_dir,
                    .game_folder = dest,
                    .network = false,
                    .gpu = false,
                    .audio = false,
                    .display = disp,
                    .memory_limit = mem_limit,
                    .env = envs,
                    .env_count = 3,
                };

                char *box_log_host = smg_path_join(pfx, "drive_c/smg/install.log");
                unlink(box_log_host);
                char *box_log_in = smg_sandbox_inside(gdir, box_log_host);

                const char **wptrs = calloc(setup_args.len + 1, sizeof(char *));
                for (size_t i = 0; i < setup_args.len; i++) wptrs[i] = setup_args.items[i];
                smg_strvec_t bwrap_argv;
                err = smg_sandbox_build_install_argv(&spec, "/smg/setup", box_log_in,
                                                     "Installation process succeeded", wptrs, &bwrap_argv);
                free(wptrs);
                free(box_log_in);

                if (smg_is_ok(err)) {
                    int lfd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                    const char **ptrs = calloc(bwrap_argv.len + 1, sizeof(char *));
                    for (size_t i = 0; i < bwrap_argv.len; i++) ptrs[i] = bwrap_argv.items[i];
                    int sp_err = 0;
                    pid_t pid = smg_proc_spawn_fds(ptrs, -1, lfd >= 0 ? lfd : -1, lfd >= 0 ? lfd : -1, true, &sp_err);
                    if (lfd >= 0) close(lfd);
                    free(ptrs);
                    smg_strvec_free(&bwrap_argv);

                    if (pid < 0) {
                        err = smg_err_io("iniciar instalador", log_path, sp_err);
                    } else {
                        int wst = 0;
                        bool timed_out = false;
                        smg_proc_wait_timeout(pid, opts->timeout_s * 1000ULL, 500, &wst, &timed_out);
                        if (smg_path_is_file(box_log_host)) {
                            smg_err_t ce = smg_copy_file(box_log_host, inno_log, 0644);
                            smg_err_free(&ce);
                        }
                        if (timed_out) {
                            err = smg_err_new(46, "el instalador excedió %llus; revisa '%s'",
                                              (unsigned long long)opts->timeout_s, inno_log);
                        } else {
                            int rc = WIFEXITED(wst) ? WEXITSTATUS(wst) : -WTERMSIG(wst);
                            smg_buf_t ilb;
                            bool has_ok = false;
                            if (smg_is_ok(smg_read_file_cap(box_log_host, 16ULL << 20, &ilb))) {
                                has_ok = ilb.data && strstr((const char *)ilb.data, "Installation process succeeded") != NULL;
                                smg_buf_free(&ilb);
                            }
                            if (rc != 0 || !has_ok) {
                                err = smg_err_new(45, "el instalador terminó (%d) sin completar la copia; revisa '%s' y '%s' y repite el mismo comando",
                                                  rc, log_path, inno_log);
                            }
                        }
                    }
                }
                free(box_log_host);
            }
            smg_xvfb_stop(&xvfb);
        }

        if (smg_is_ok(err) && !native) {
            char *tmp_fg = smg_path_join(dest, "temp-fitgirl");
            smg_rm_rf(tmp_fg);
            free(tmp_fg);
            smg_progress_timing(&prog, "extract", smg_now_mono_ms() - t_ext0);
        }
    }

    /* Step [4/6] File & Executable Verification */
    const char *verify_root = (native && stage_dir) ? stage_dir : dest;
    char *exe_path = NULL;
    char exe_sha[65] = {0};

    if (smg_is_ok(err) && !resumed_verified) {
        puts("[4/6] Verificando archivos instalados con el manifiesto (sin QuickSFV)…");
        smg_progress_step(&prog, 4, 6, "Verificando los archivos instalados");
        uint64_t t_v0 = smg_now_mono_ms();
        err = verify_installed_md5(verify_root, &prog, &has_manifest, &verified_cnt);
        if (smg_is_ok(err)) {
            smg_progress_timing(&prog, "verify_installed", smg_now_mono_ms() - t_v0);
            if (has_manifest) {
                printf("      %zu archivos correctos\n", verified_cnt);
                smg_progress_verified(&prog, verified_cnt);
            } else {
                puts("      el instalador no trae manifiesto de archivos instalados");
            }
        }
    }

    if (smg_is_ok(err)) {
        err = pick_executable(verify_root, &rep, opts->exe, &exe_path);
        if (smg_is_ok(err)) {
            err = smg_sha256_file(exe_path, exe_sha);
        }
    }

    if (smg_is_ok(err) && native && stage_dir) {
        /* Rewrite exe_path from stage_dir to dest before publishing */
        const char *rel = exe_path + strlen(stage_dir);
        while (*rel == '/') rel++;
        char *final_exe = smg_path_join(dest, rel);
        err = smg_native_publish(stage_dir, dest);
        free(stage_dir);
        stage_dir = NULL;
        if (smg_is_ok(err)) {
            free(exe_path);
            exe_path = final_exe;
        } else {
            free(final_exe);
        }
    }
    if (stage_dir) { smg_rm_rf(stage_dir); free(stage_dir); stage_dir = NULL; }

    /* Checkpoint files_ready + Step [5/6] Prerequisites */
    smg_prereq_receipt_t *receipts = NULL;
    size_t receipt_cnt = 0;

    if (smg_is_ok(err)) {
        yyjson_mut_doc *cdoc = yyjson_mut_doc_new(NULL);
        yyjson_mut_doc_set_root(cdoc, build_recipe_obj(cdoc, mode_str, selected_comp, prereqs, prereq_cnt,
                                                       &rep, scan_report_path, dest, &setup_args, rt,
                                                       rec_log, rec_inno, disp_str, mem_limit,
                                                       true, exe_path, exe_sha, has_manifest, verified_cnt,
                                                       NULL, 0, 0, &prog));
        err = update_game_json(gjson, "installing", cdoc);
        yyjson_mut_doc_free(cdoc);
    }

    if (smg_is_ok(err)) {
        err = smg_prereq_install_for_game(root, gdir, rt, pfx, prereqs, prereq_cnt, false, 600,
                                          &prog, &receipts, &receipt_cnt);
    }

    if (smg_is_ok(err)) {
        smg_progress_finish_phase(&prog);
        uint64_t secs = (smg_now_mono_ms() - t_start) / 1000ULL;
        for (size_t i = 0; i < prog.timing_count; i++) {
            printf("      tiempo %s: %.1f s\n", prog.timings[i].phase, prog.timings[i].seconds);
        }

        yyjson_mut_doc *fdoc = yyjson_mut_doc_new(NULL);
        yyjson_mut_doc_set_root(fdoc, build_recipe_obj(fdoc, mode_str, selected_comp, prereqs, prereq_cnt,
                                                       &rep, scan_report_path, dest, &setup_args, rt,
                                                       rec_log, rec_inno, disp_str, mem_limit,
                                                       true, exe_path, exe_sha, has_manifest, verified_cnt,
                                                       receipts, receipt_cnt, secs, &prog));
        char *rec_path = smg_path_join(gdir, "recipe.json");
        err = smg_json_write_file(rec_path, fdoc, true);
        free(rec_path);
        if (smg_is_ok(err)) err = update_game_json(gjson, "installed", fdoc);
        yyjson_mut_doc_free(fdoc);

        if (smg_is_ok(err)) {
            char *gdk = smg_path_join(dest, "MicrosoftGame.Config");
            if (smg_path_is_file(gdk) && !smg_str_contains_ci(rt, "GDK")) {
                puts("Aviso: es un juego Microsoft GDK; para jugarlo instala con un runtime GDK: smg runtime install gdk-proton y repite con --runtime …/GDK-Proton…");
            }
            free(gdk);

            printf("[6/6] Instalado: %s en %s (%llu min). Juega con: smg run %s\n",
                   id, dest, (unsigned long long)(secs / 60ULL), id);

            smg_strvec_t scs;
            smg_strvec_init(&scs);
            if (!opts->no_shortcut) {
                smg_progress_step(&prog, 6, 6, "Creando el acceso directo");
                smg_err_t sce = smg_shortcut_create(id, &scs);
                if (!smg_is_ok(sce)) {
                    fprintf(stderr, "smg: aviso: no se creó el acceso directo: %s\n", sce.msg ? sce.msg : "");
                    smg_err_free(&sce);
                } else {
                    for (size_t i = 0; i < scs.len; i++) printf("      acceso directo: %s\n", scs.items[i]);
                }
            }

            if (opts->progress_json) {
                yyjson_mut_doc *ev = yyjson_mut_doc_new(NULL);
                yyjson_mut_val *eo = yyjson_mut_obj(ev);
                yyjson_mut_doc_set_root(ev, eo);
                yyjson_mut_obj_add_str(ev, eo, "event", "done");
                yyjson_mut_obj_add_str(ev, eo, "id", id);
                yyjson_mut_obj_add_str(ev, eo, "dest", dest);
                yyjson_mut_val *sa = yyjson_mut_arr(ev);
                for (size_t i = 0; i < scs.len; i++) yyjson_mut_arr_add_str(ev, sa, scs.items[i]);
                yyjson_mut_obj_add_val(ev, eo, "shortcuts", sa);
                yyjson_mut_obj_add_uint(ev, eo, "seconds", secs);
                char *ip = smg_path_join(gdir, "icon.png");
                if (smg_path_is_file(ip)) yyjson_mut_obj_add_strcpy(ev, eo, "icon", ip);
                else yyjson_mut_obj_add_null(ev, eo, "icon");
                free(ip);
                smg_progress_emit_doc(&prog, ev);
                yyjson_mut_doc_free(ev);
            }
            smg_strvec_free(&scs);
        }
    } else {
        smg_err_t uerr = update_game_json(gjson, "install_failed", NULL);
        smg_err_free(&uerr);
    }

    smg_prereq_receipts_free(receipts, receipt_cnt);
    smg_strvec_free(&setup_args);
    free(exe_path); free(log_path); free(inno_log); free(selected_comp);
    free(rt); free(pfx); free(gjson); free(dest); free(gdir); free(id);

fail_locked:
    free(scan_report_path);
    smg_runtime_unlock(&rt_lock);
    free(root);
fail_early:
    if (scan_work) { smg_rm_rf(scan_work); free(scan_work); }
    smg_scan_report_free(&rep);
    free(source_dir); free(setup_canon); free(setup_owned); free(runtime_owned); free(recipe_sha);
    if (!smg_is_ok(err)) smg_progress_error(&prog, err.code, err.msg);
    smg_progress_free(&prog);
    return err;
}

smg_err_t smg_install_cli(int argc, char **argv) {
    smg_install_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.timeout_s = 7200;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--recipe") == 0 && i + 1 < argc) opts.recipe = argv[++i];
        else if (strcmp(argv[i], "--id") == 0 && i + 1 < argc) opts.id = argv[++i];
        else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) opts.dir = argv[++i];
        else if (strcmp(argv[i], "--runtime") == 0 && i + 1 < argc) opts.runtime = argv[++i];
        else if (strcmp(argv[i], "--exe") == 0 && i + 1 < argc) opts.exe = argv[++i];
        else if (strcmp(argv[i], "--components") == 0 && i + 1 < argc) opts.components = argv[++i];
        else if (strcmp(argv[i], "--expected-sha256") == 0 && i + 1 < argc) {
            opts.expected_sha256 = argv[++i];
            if (!smg_is_hex_len(opts.expected_sha256, 64)) {
                return smg_err_new(2, "se esperan 64 caracteres hexadecimales");
            }
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            if (!smg_parse_u64(argv[++i], &opts.timeout_s) || opts.timeout_s < 1 || opts.timeout_s > 86400) {
                return smg_err_new(2, "--timeout debe estar entre 1 y 86400");
            }
        } else if (strcmp(argv[i], "--max-ram") == 0 && i + 1 < argc) {
            uint64_t gib = 0;
            if (!smg_parse_u64(argv[++i], &gib) || gib < 1) return smg_err_new(2, "--max-ram inválido");
            opts.has_max_ram = true;
            opts.max_ram_bytes = gib << 30;
        } else if (strcmp(argv[i], "--unpack-jobs") == 0 && i + 1 < argc) {
            uint64_t j = 0;
            if (!smg_parse_u64(argv[++i], &j) || j < 1 || j > 16) return smg_err_new(2, "--unpack-jobs debe estar entre 1 y 16");
            opts.unpack_jobs = (size_t)j;
        } else if (strcmp(argv[i], "--progress-json") == 0) opts.progress_json = true;
        else if (strcmp(argv[i], "--no-shortcut") == 0) opts.no_shortcut = true;
        else if (strcmp(argv[i], "--use-current-display") == 0) opts.use_current_display = true;
        else if (strcmp(argv[i], "--low-ram") == 0) opts.low_ram = true;
        else if (strcmp(argv[i], "--use-setup") == 0) opts.use_setup = true;
        else if (strcmp(argv[i], "--native") == 0) opts.native = true;
        else if (strcmp(argv[i], "--accept-risk") == 0) opts.accept_risk = true;
        else if (!opts.setup) opts.setup = argv[i];
        else return smg_err_new(2, "argumento inesperado: %s", argv[i]);
    }

    if (opts.recipe && opts.runtime) return smg_err_new(2, "--recipe no se puede combinar con --runtime");
    if (opts.native && (opts.use_setup || opts.components || opts.accept_risk)) {
        return smg_err_new(2, "--native no admite --use-setup, --components ni --accept-risk");
    }
    return smg_install_execute(&opts);
}
