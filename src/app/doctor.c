/* SPDX-License-Identifier: GPL-3.0-only */
#include "app/doctor.h"
#include "app/runtime.h"
#include "common/smg_fs.h"
#include "common/smg_json.h"
#include "common/smg_proc.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <unistd.h>

typedef struct {
    char *pci_address;
    char *vendor_id;
    char *device_id;
    char *driver;
} doc_gpu_t;

static int cmp_gpu(const void *a, const void *b) {
    const doc_gpu_t *ga = a, *gb = b;
    return strcmp(ga->pci_address, gb->pci_address);
}

static char *read_distro(void) {
    smg_buf_t b;
    smg_err_t err = smg_read_file_cap("/etc/os-release", 16384, &b);
    if (!smg_is_ok(err)) { smg_err_free(&err); return NULL; }
    char *res = NULL;
    const char *p = (const char *)b.data;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len > 12 && strncmp(p, "PRETTY_NAME=", 12) == 0) {
            const char *v = p + 12;
            size_t vlen = len - 12;
            if (vlen >= 2 && v[0] == '"' && v[vlen - 1] == '"') {
                v++; vlen -= 2;
            }
            res = smg_strndup(v, vlen);
            break;
        }
        if (!nl) break;
        p = nl + 1;
    }
    smg_buf_free(&b);
    return res;
}

static const char *probe_vulkan(void) {
    char *vk = NULL;
    if (!smg_find_in_path("vulkaninfo", &vk)) return "tool_missing";
    const char *argv[] = { vk, "--summary", NULL };
    smg_proc_result_t r;
    smg_proc_run(argv, 2000, false, false, &r);
    free(vk);
    const char *st = "timeout_or_wait_error";
    if (!r.spawn_failed && !r.timed_out) {
        st = (r.exit_code == 0) ? "available" : "probe_failed";
    }
    smg_proc_result_free(&r);
    return st;
}

smg_err_t smg_doctor_cli(bool json) {
    char *distro = read_distro();
    char *kernel = smg_read_text_trimmed("/proc/sys/kernel/osrelease", 512);
    const char *vulkan = probe_vulkan();

    doc_gpu_t *gpus = NULL;
    size_t gpu_count = 0;
    DIR *d = opendir("/sys/bus/pci/devices");
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char *cls_p = smg_asprintf("/sys/bus/pci/devices/%s/class", de->d_name);
            char *cls = cls_p ? smg_read_text_trimmed(cls_p, 64) : NULL;
            free(cls_p);
            if (cls && smg_str_starts(cls, "0x03")) {
                doc_gpu_t *ng = realloc(gpus, (gpu_count + 1) * sizeof(*ng));
                if (ng) {
                    gpus = ng;
                    char *vp = smg_asprintf("/sys/bus/pci/devices/%s/vendor", de->d_name);
                    char *dp = smg_asprintf("/sys/bus/pci/devices/%s/device", de->d_name);
                    char *drp = smg_asprintf("/sys/bus/pci/devices/%s/driver", de->d_name);
                    char link_buf[PATH_MAX];
                    char *drv = NULL;
                    if (drp) {
                        ssize_t n = readlink(drp, link_buf, sizeof(link_buf) - 1);
                        if (n > 0) {
                            link_buf[n] = '\0';
                            drv = smg_strdup(smg_path_basename(link_buf));
                        }
                    }
                    gpus[gpu_count++] = (doc_gpu_t){
                        .pci_address = smg_strdup(de->d_name),
                        .vendor_id = vp ? smg_read_text_trimmed(vp, 64) : NULL,
                        .device_id = dp ? smg_read_text_trimmed(dp, 64) : NULL,
                        .driver = drv
                    };
                    free(vp); free(dp); free(drp);
                }
            }
            free(cls);
        }
        closedir(d);
    }
    if (gpu_count > 1) qsort(gpus, gpu_count, sizeof(*gpus), cmp_gpu);

    char *root = NULL;
    smg_err_t rerr = smg_data_root(&root);
    bool root_missing = !smg_is_ok(rerr);
    if (root_missing) {
        smg_err_free(&rerr);
        root = smg_strdup(".");
    }
    uint64_t avail_bytes = 0;
    bool has_avail = smg_available_space(root, &avail_bytes);

    smg_strvec_t protons;
    smg_runtime_detect(root_missing ? NULL : root, &protons);

    char *umu = NULL;
    smg_find_in_path("umu-run", &umu);

    char *steam = NULL;
    if (!smg_find_in_path("steam", &steam) && !root_missing) {
        char *data_parent = smg_path_parent(root);
        if (data_parent) {
            char *sh = smg_path_join(data_parent, "Steam/steam.sh");
            if (sh && smg_path_is_file(sh)) steam = sh;
            else free(sh);
            free(data_parent);
        }
    }

    smg_strvec_t warnings;
    smg_strvec_init(&warnings);
    if (!distro) smg_strvec_push_dup(&warnings, "No se pudo leer /etc/os-release");
    if (!kernel) smg_strvec_push_dup(&warnings, "No se pudo leer el kernel en /proc");
    if (gpu_count == 0) smg_strvec_push_dup(&warnings, "No se detectaron GPU PCI; revisa /sys/bus/pci/devices");
    if (strcmp(vulkan, "available") != 0) smg_strvec_push_dup(&warnings, "Vulkan no confirmado: instala vulkan-tools y revisa el driver Vulkan");
    if (!has_avail) smg_strvec_push_dup(&warnings, "No se pudo consultar espacio disponible");
    if (protons.len == 0) smg_strvec_push_dup(&warnings, "No se encontró Proton en rutas conocidas; usa smg runtime install ge-proton");
    if (!umu) smg_strvec_push_dup(&warnings, "umu-run no está en PATH");
    if (root_missing) smg_strvec_push_dup(&warnings, "HOME y XDG_DATA_HOME ausentes; espacio consultado en el directorio actual");

    smg_err_t res = SMG_OK;
    if (json) {
        yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
        yyjson_mut_val *obj = yyjson_mut_obj(doc);
        yyjson_mut_doc_set_root(doc, obj);
        yyjson_mut_obj_add_uint(doc, obj, "schema_version", 1);
        if (distro) yyjson_mut_obj_add_str(doc, obj, "distro", distro); else yyjson_mut_obj_add_null(doc, obj, "distro");
        if (kernel) yyjson_mut_obj_add_str(doc, obj, "kernel", kernel); else yyjson_mut_obj_add_null(doc, obj, "kernel");

        yyjson_mut_val *garr = yyjson_mut_arr(doc);
        for (size_t i = 0; i < gpu_count; i++) {
            yyjson_mut_val *go = yyjson_mut_obj(doc);
            yyjson_mut_obj_add_str(doc, go, "pci_address", gpus[i].pci_address);
            if (gpus[i].vendor_id) yyjson_mut_obj_add_str(doc, go, "vendor_id", gpus[i].vendor_id); else yyjson_mut_obj_add_null(doc, go, "vendor_id");
            if (gpus[i].device_id) yyjson_mut_obj_add_str(doc, go, "device_id", gpus[i].device_id); else yyjson_mut_obj_add_null(doc, go, "device_id");
            if (gpus[i].driver) yyjson_mut_obj_add_str(doc, go, "driver", gpus[i].driver); else yyjson_mut_obj_add_null(doc, go, "driver");
            yyjson_mut_arr_append(garr, go);
        }
        yyjson_mut_obj_add_val(doc, obj, "gpus", garr);
        yyjson_mut_obj_add_str(doc, obj, "vulkan", vulkan);
        yyjson_mut_obj_add_str(doc, obj, "storage_path", root);
        if (has_avail) yyjson_mut_obj_add_uint(doc, obj, "available_bytes", avail_bytes);
        else yyjson_mut_obj_add_null(doc, obj, "available_bytes");

        yyjson_mut_val *parr = yyjson_mut_arr(doc);
        for (size_t i = 0; i < protons.len; i++) yyjson_mut_arr_add_str(doc, parr, protons.items[i]);
        yyjson_mut_obj_add_val(doc, obj, "proton", parr);

        if (umu) yyjson_mut_obj_add_str(doc, obj, "umu", umu); else yyjson_mut_obj_add_null(doc, obj, "umu");
        if (steam) yyjson_mut_obj_add_str(doc, obj, "steam", steam); else yyjson_mut_obj_add_null(doc, obj, "steam");

        yyjson_mut_val *warr = yyjson_mut_arr(doc);
        for (size_t i = 0; i < warnings.len; i++) yyjson_mut_arr_add_str(doc, warr, warnings.items[i]);
        yyjson_mut_obj_add_val(doc, obj, "warnings", warr);

        res = smg_json_print_stdout(doc, true);
        yyjson_mut_doc_free(doc);
    } else {
        printf("Sistema: %s · kernel %s\n", distro ? distro : "desconocido", kernel ? kernel : "desconocido");
        printf("Vulkan: %s\n", vulkan);
        for (size_t i = 0; i < gpu_count; i++) {
            printf("GPU PCI %s: %s:%s · driver %s\n",
                   gpus[i].pci_address,
                   gpus[i].vendor_id ? gpus[i].vendor_id : "desconocido",
                   gpus[i].device_id ? gpus[i].device_id : "desconocido",
                   gpus[i].driver ? gpus[i].driver : "desconocido");
        }
        if (has_avail) {
            printf("Espacio disponible: %llu bytes en %s\n", (unsigned long long)avail_bytes, root);
        } else {
            printf("Espacio disponible: desconocido bytes en %s\n", root);
        }
        printf("Proton: %zu instalación(es) detectada(s)\n", protons.len);
        for (size_t i = 0; i < protons.len; i++) printf("  %s\n", protons.items[i]);
        printf("umu: %s\n", umu ? umu : "no detectado");
        printf("Steam: %s\n", steam ? steam : "no detectado");
        for (size_t i = 0; i < warnings.len; i++) printf("Aviso: %s\n", warnings.items[i]);
        printf("\n");
        if (ferror(stdout) || fflush(stdout) == EOF) {
            res = (errno == EPIPE) ? smg_err_epipe() : smg_err_new(1, "no se pudo escribir el informe: %s", strerror(errno));
        }
    }

    for (size_t i = 0; i < gpu_count; i++) {
        free(gpus[i].pci_address); free(gpus[i].vendor_id);
        free(gpus[i].device_id); free(gpus[i].driver);
    }
    free(gpus);
    free(distro); free(kernel); free(root); free(umu); free(steam);
    smg_strvec_free(&protons);
    smg_strvec_free(&warnings);
    return res;
}
