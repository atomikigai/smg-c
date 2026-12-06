/* SPDX-License-Identifier: GPL-3.0-only */
#include "common/smg_sys.h"
#include "common/smg_fs.h"

#include <sched.h>
#include <unistd.h>

static uint64_t parse_meminfo_kb(const char *buf, const char *key) {
    size_t klen = strlen(key);
    const char *p = buf;
    while (*p) {
        if (strncmp(p, key, klen) == 0 && p[klen] == ':') {
            const char *v = p + klen + 1;
            while (*v == ' ' || *v == '\t') v++;
            char *end = NULL;
            unsigned long long kb = strtoull(v, &end, 10);
            if (end && end != v) return (uint64_t)kb * 1024ULL;
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

static size_t detect_affinity_cpus(void) {
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) == 0) {
        int cnt = CPU_COUNT(&set);
        if (cnt > 0) return (size_t)cnt;
    }
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return (n > 0) ? (size_t)n : 1;
}

smg_resources_t smg_resources_detect(void) {
    smg_resources_t r;
    r.cpus = detect_affinity_cpus();
    r.total_ram = 0;
    r.available_ram = 0;

    smg_buf_t meminfo;
    smg_err_t err = smg_read_file_cap("/proc/meminfo", 65536, &meminfo);
    if (smg_is_ok(err)) {
        r.total_ram = parse_meminfo_kb((const char *)meminfo.data, "MemTotal");
        r.available_ram = parse_meminfo_kb((const char *)meminfo.data, "MemAvailable");
        if (r.available_ram == 0) r.available_ram = r.total_ram;
        smg_buf_free(&meminfo);
    } else {
        smg_err_free(&err);
    }

    /* Walk cgroup v2 hierarchy up to /sys/fs/cgroup */
    smg_buf_t cg;
    err = smg_read_file_cap("/proc/self/cgroup", 8192, &cg);
    if (smg_is_ok(err)) {
        const char *p = (const char *)cg.data;
        const char *rel = NULL;
        while (*p) {
            const char *nl = strchr(p, '\n');
            if (strncmp(p, "0::", 3) == 0) {
                rel = p + 3;
                break;
            }
            if (!nl) break;
            p = nl + 1;
        }
        if (rel) {
            const char *nl = strchr(rel, '\n');
            size_t rlen = nl ? (size_t)(nl - rel) : strlen(rel);
            while (rlen > 0 && (rel[rlen - 1] == '\r' || rel[rlen - 1] == '/')) rlen--;
            char *rel_copy = smg_strndup(rel, rlen);
            if (rel_copy) {
                char *dir = (rel_copy[0] == '/')
                    ? smg_asprintf("/sys/fs/cgroup%s", rel_copy)
                    : smg_asprintf("/sys/fs/cgroup/%s", rel_copy);
                free(rel_copy);
                while (dir && smg_path_has_prefix(dir, "/sys/fs/cgroup")) {
                    char *cpu_max_p = smg_path_join(dir, "cpu.max");
                    if (cpu_max_p) {
                        char *s = smg_read_text_trimmed(cpu_max_p, 256);
                        free(cpu_max_p);
                        if (s && strncmp(s, "max", 3) != 0) {
                            unsigned long long quota = 0, period = 0;
                            if (sscanf(s, "%llu %llu", &quota, &period) == 2 && period > 0) {
                                size_t c = (size_t)((quota + period - 1) / period);
                                if (c < 1) c = 1;
                                if (c < r.cpus) r.cpus = c;
                            }
                        }
                        free(s);
                    }
                    char *mem_max_p = smg_path_join(dir, "memory.max");
                    if (mem_max_p) {
                        char *s = smg_read_text_trimmed(mem_max_p, 256);
                        free(mem_max_p);
                        uint64_t limit = 0;
                        if (s && strcmp(s, "max") != 0 && smg_parse_u64(s, &limit)) {
                            if (r.total_ram == 0 || limit < r.total_ram) r.total_ram = limit;
                            char *mem_cur_p = smg_path_join(dir, "memory.current");
                            uint64_t cur = 0;
                            if (mem_cur_p) {
                                char *cs = smg_read_text_trimmed(mem_cur_p, 256);
                                free(mem_cur_p);
                                if (cs) {
                                    smg_parse_u64(cs, &cur);
                                    free(cs);
                                }
                            }
                            uint64_t avail = (limit > cur) ? (limit - cur) : 0;
                            if (avail < r.available_ram || r.available_ram == 0) {
                                r.available_ram = avail;
                            }
                        }
                        free(s);
                    }
                    if (strcmp(dir, "/sys/fs/cgroup") == 0) {
                        free(dir);
                        break;
                    }
                    char *parent = smg_path_parent(dir);
                    free(dir);
                    dir = parent;
                }
            }
        }
        smg_buf_free(&cg);
    } else {
        smg_err_free(&err);
    }

    if (r.total_ram > 0 && r.available_ram > r.total_ram) {
        r.available_ram = r.total_ram;
    }
    if (r.cpus < 1) r.cpus = 1;
    return r;
}

size_t smg_workers_for_items(const smg_resources_t *r, size_t items) {
    size_t c = r->cpus;
    if (c < 1) c = 1;
    if (c > 64) c = 64;
    if (items < 1) items = 1;
    return c < items ? c : items;
}

size_t smg_recommended_unpack_jobs(const smg_resources_t *r, uint64_t memory_limit) {
    const uint64_t gib = 1ULL << 30;
    if (r->cpus <= 2 || memory_limit < 4ULL * gib) return 1;
    size_t by_cpu = r->cpus / 2;
    if (by_cpu < 1) by_cpu = 1;
    size_t by_ram = (size_t)(memory_limit / (3ULL * gib));
    if (by_ram < 1) by_ram = 1;
    size_t n = by_cpu < by_ram ? by_cpu : by_ram;
    if (n > 16) n = 16;
    return n;
}

uint64_t smg_default_install_limit(void) {
    smg_resources_t r = smg_resources_detect();
    const uint64_t mib = 1ULL << 20;
    const uint64_t gib = 1ULL << 30;
    if (r.total_ram == 0) return 3ULL * gib;

    uint64_t cap = 0;
    if (r.total_ram <= 6ULL * gib) {
        uint64_t reserve = r.total_ram / 4ULL;
        if (reserve < 768ULL * mib) reserve = 768ULL * mib;
        if (reserve > 1536ULL * mib) reserve = 1536ULL * mib;
        uint64_t a = (r.total_ram / 10ULL) * 7ULL;
        uint64_t b = (r.available_ram > reserve) ? (r.available_ram - reserve) : 0;
        cap = a < b ? a : b;
        if (cap < 1536ULL * mib) cap = 1536ULL * mib;
    } else {
        uint64_t a = (r.total_ram / 10ULL) * 7ULL;
        uint64_t b = (r.total_ram > 4ULL * gib) ? (r.total_ram - 4ULL * gib) : 0;
        uint64_t c = (r.available_ram > 4ULL * gib) ? (r.available_ram - 4ULL * gib) : 0;
        cap = a < b ? a : b;
        if (c < cap) cap = c;
        if (cap < 3ULL * gib) cap = 3ULL * gib;
    }
    uint64_t max_avail = r.available_ram > (1024ULL * mib) ? r.available_ram : (1024ULL * mib);
    if (cap > max_avail) cap = max_avail;
    return cap;
}
