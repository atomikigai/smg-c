/* SPDX-License-Identifier: GPL-3.0-only */
/* Microbench + differential checks for SMG crypto/codec hot paths.
 * Usage: bench_kernels [check|bench] [--bytes N] [--iters N]
 */
#include "common/smg_crypto.h"
#include "codecs/srep.h"
#include "codecs/xtool.h"
#include "libdeflate.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static uint64_t nsec_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int expect_hex(const char *label, const uint8_t *dig, size_t n, const char *want) {
    char got[129];
    if (n == 20) smg_sha1_hex(dig, got);
    else if (n == 32) smg_sha256_hex(dig, got);
    else if (n == 16) smg_md5_hex(dig, got);
    else return 1;
    if (strcmp(got, want) != 0) {
        fprintf(stderr, "FAIL %s: got %s want %s\n", label, got, want);
        return 1;
    }
    return 0;
}

static int check_sha1_vectors(void) {
    int rc = 0;
    uint8_t dig[20];
    smg_sha1_t ctx;

    smg_sha1_init(&ctx);
    smg_sha1_final(&ctx, dig);
    rc |= expect_hex("sha1(\"\")", dig, 20, "da39a3ee5e6b4b0d3255bfef95601890afd80709");

    smg_sha1_init(&ctx);
    smg_sha1_update(&ctx, "abc", 3);
    smg_sha1_final(&ctx, dig);
    rc |= expect_hex("sha1(\"abc\")", dig, 20, "a9993e364706816aba3e25717850c26c9cd0d89d");

    uint8_t *million = malloc(1000000);
    if (!million) return 1;
    memset(million, 'a', 1000000);
    smg_sha1_init(&ctx);
    smg_sha1_update(&ctx, million, 1000000);
    smg_sha1_final(&ctx, dig);
    rc |= expect_hex("sha1(1e6 'a')", dig, 20, "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
    free(million);
    return rc;
}

static int check_sha1_diff(size_t bytes) {
    size_t blocks = bytes / 64;
    if (blocks == 0) blocks = 1;
    uint8_t *buf = malloc(blocks * 64);
    if (!buf) return 1;
    for (size_t i = 0; i < blocks * 64; i++) buf[i] = (uint8_t)(i * 131u + 17u);

    uint32_t st_c[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    uint32_t st_d[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    smg_sha1_blocks_scalar(st_c, buf, blocks);
    smg_sha1_blocks(st_d, buf, blocks);
    int rc = 0;
    if (memcmp(st_c, st_d, sizeof(st_c)) != 0) {
        fprintf(stderr, "FAIL sha1 blocks scalar vs dispatch (%zu blocks)\n", blocks);
        rc = 1;
    }

    free(buf);
    return rc;
}

static void report_gbps(const char *name, size_t bytes, uint64_t ns, int iters) {
    double sec = (double)ns / 1e9;
    double gbps = ((double)bytes * (double)iters) / sec / 1e9;
    printf("%-22s  %6.2f GB/s  (%zu B × %d, %.3f ms)\n",
           name, gbps, bytes, iters, sec * 1e3);
}

static void bench_sha1(size_t bytes, int iters) {
    size_t blocks = bytes / 64;
    if (blocks == 0) return;
    uint8_t *buf = malloc(blocks * 64);
    if (!buf) return;
    memset(buf, 0xA5, blocks * 64);

    uint32_t st[5];
    uint64_t t0 = nsec_now();
    for (int i = 0; i < iters; i++) {
        st[0] = 0x67452301u;
        st[1] = 0xEFCDAB89u;
        st[2] = 0x98BADCFEu;
        st[3] = 0x10325476u;
        st[4] = 0xC3D2E1F0u;
        smg_sha1_blocks_scalar(st, buf, blocks);
    }
    uint64_t t1 = nsec_now();
    report_gbps("sha1_scalar", blocks * 64, t1 - t0, iters);

    t0 = nsec_now();
    for (int i = 0; i < iters; i++) {
        st[0] = 0x67452301u;
        st[1] = 0xEFCDAB89u;
        st[2] = 0x98BADCFEu;
        st[3] = 0x10325476u;
        st[4] = 0xC3D2E1F0u;
        smg_sha1_blocks(st, buf, blocks);
    }
    t1 = nsec_now();
    report_gbps("sha1_dispatch", blocks * 64, t1 - t0, iters);
    free(buf);
}

static void bench_sha256_md5_crc(size_t bytes, int iters) {
    uint8_t *buf = malloc(bytes);
    if (!buf) return;
    memset(buf, 0x5A, bytes);

    uint64_t t0 = nsec_now();
    for (int i = 0; i < iters; i++) {
        smg_sha256_t c;
        smg_sha256_init(&c);
        smg_sha256_update(&c, buf, bytes);
        uint8_t d[32];
        smg_sha256_final(&c, d);
    }
    uint64_t t1 = nsec_now();
    report_gbps("sha256", bytes, t1 - t0, iters);

    t0 = nsec_now();
    for (int i = 0; i < iters; i++) {
        smg_md5_t c;
        smg_md5_init(&c);
        smg_md5_update(&c, buf, bytes);
        uint8_t d[16];
        smg_md5_final(&c, d);
    }
    t1 = nsec_now();
    report_gbps("md5", bytes, t1 - t0, iters);

    t0 = nsec_now();
    for (int i = 0; i < iters; i++) (void)smg_crc32_oneshot(SMG_CRC_IEEE, buf, bytes);
    t1 = nsec_now();
    report_gbps("crc32_ieee", bytes, t1 - t0, iters);
    free(buf);
}

static void bench_copy_overlap(size_t bytes, int iters) {
    uint8_t *buf = malloc(bytes + 64);
    if (!buf) return;
    memset(buf, 0x11, bytes + 64);
    uint64_t t0 = nsec_now();
    for (int i = 0; i < iters; i++) smg_copy_overlap(buf + 1, buf, bytes);
    uint64_t t1 = nsec_now();
    report_gbps("copy_overlap", bytes, t1 - t0, iters);
    free(buf);
}

static int bench_gdeflate(size_t bytes, int iters) {
    /* XTool GDeflate tiles are 64 KiB — match that contract. */
    const size_t tile = 64u * 1024u;
    size_t ntiles = bytes / tile;
    if (ntiles == 0) ntiles = 1;
    size_t total = ntiles * tile;
    uint8_t *src = malloc(total);
    uint8_t *dst = malloc(tile + 4096);
    if (!src || !dst) {
        free(src);
        free(dst);
        return 1;
    }
    for (size_t i = 0; i < total; i++) src[i] = (uint8_t)((i * 17u) ^ (i >> 8));

    struct libdeflate_gdeflate_compressor *c = libdeflate_alloc_gdeflate_compressor(9);
    if (!c) {
        free(src);
        free(dst);
        return 1;
    }

    uint64_t t0 = nsec_now();
    size_t out_n = 0;
    for (int i = 0; i < iters; i++) {
        for (size_t t = 0; t < ntiles; t++) {
            struct libdeflate_gdeflate_out_page pg = {.data = dst, .nbytes = tile + 4096};
            out_n = libdeflate_gdeflate_compress(c, src + t * tile, tile, &pg, 1);
            if (out_n == 0) {
                fprintf(stderr, "FAIL gdeflate compress tile %zu\n", t);
                libdeflate_free_gdeflate_compressor(c);
                free(src);
                free(dst);
                return 1;
            }
        }
    }
    uint64_t t1 = nsec_now();
    report_gbps("gdeflate_lvl9_64k", total, t1 - t0, iters);
    printf("  (last tile compressed ~%zu B)\n", out_n);
    libdeflate_free_gdeflate_compressor(c);
    free(src);
    free(dst);
    return 0;
}

static int stress_codecs(int loops) {
    const char *srep_in = "e2e/datos/srep/future-lz.srep";
    const char *xtl_in = "e2e/datos/xtool/streams.xtl";
    char out[128];
    uint64_t t0 = nsec_now();
    for (int i = 0; i < loops; i++) {
        snprintf(out, sizeof(out), "build/bench-srep-%d.out", i);
        smg_err_t e = smg_srep_decode_file(srep_in, out, 10240000);
        unlink(out);
        if (!smg_is_ok(e)) {
            fprintf(stderr, "FAIL srep: %s\n", e.msg ? e.msg : "?");
            smg_err_free(&e);
            return 1;
        }
    }
    uint64_t t1 = nsec_now();
    printf("srep_decode_10MiB       %d loops in %.3f ms\n", loops, (double)(t1 - t0) / 1e6);

    t0 = nsec_now();
    for (int i = 0; i < loops; i++) {
        snprintf(out, sizeof(out), "build/bench-xtl-%d.out", i);
        smg_err_t e = smg_xtool_decode_file(xtl_in, out, 1513, 2);
        unlink(out);
        if (!smg_is_ok(e)) {
            fprintf(stderr, "FAIL xtool: %s\n", e.msg ? e.msg : "?");
            smg_err_free(&e);
            return 1;
        }
    }
    t1 = nsec_now();
    printf("xtool_decode_1513B      %d loops in %.3f ms\n", loops, (double)(t1 - t0) / 1e6);
    return 0;
}

typedef struct {
    const char *mode;
    size_t bytes;
    int iters;
    int loops;
} bench_opts_t;

static void usage(const char *argv0) {
    fprintf(stderr, "uso: %s check|bench|stress [--bytes N] [--iters N] [--loops N]\n", argv0);
}

static int parse_opts(int argc, char **argv, bench_opts_t *o) {
    o->mode = argc > 1 ? argv[1] : "check";
    o->bytes = 64u * 1024u * 1024u;
    o->iters = 8;
    o->loops = 200;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--bytes") == 0 && i + 1 < argc) {
            o->bytes = (size_t)strtoull(argv[++i], NULL, 10);
            continue;
        }
        if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            o->iters = atoi(argv[++i]);
            continue;
        }
        if (strcmp(argv[i], "--loops") == 0 && i + 1 < argc) {
            o->loops = atoi(argv[++i]);
            continue;
        }
        usage(argv[0]);
        return 2;
    }
    return 0;
}

static int run_mode(const bench_opts_t *o) {
    if (strcmp(o->mode, "check") == 0) {
        size_t diff_n = o->bytes > 256 * 1024 ? 256 * 1024 : o->bytes;
        int rc = check_sha1_vectors();
        rc |= check_sha1_diff(diff_n);
        if (rc == 0) puts("check: OK");
        return rc;
    }
    if (strcmp(o->mode, "bench") == 0) {
        size_t copy_n = o->bytes > (16u << 20) ? (16u << 20) : o->bytes;
        size_t gd_n = o->bytes > (4u << 20) ? (4u << 20) : o->bytes;
        int gd_iters = o->iters > 4 ? 4 : o->iters;
        bench_sha1(o->bytes, o->iters);
        bench_sha256_md5_crc(o->bytes, o->iters);
        bench_copy_overlap(copy_n, o->iters);
        return bench_gdeflate(gd_n, gd_iters);
    }
    if (strcmp(o->mode, "stress") == 0) return stress_codecs(o->loops);
    return -1;
}

int main(int argc, char **argv) {
    bench_opts_t opts;
    int pr = parse_opts(argc, argv, &opts);
    if (pr != 0) return pr;

    const smg_cpu_caps_t *caps = smg_cpu_caps();
    printf("cpu: sha_ni=%d avx2=%d pclmul=%d vpclmul=%d simd_off=%d\n",
           caps->sha_ni, caps->avx2, caps->pclmulqdq, caps->vpclmulqdq, caps->simd_disabled);

    int rc = run_mode(&opts);
    if (rc < 0) {
        usage(argv[0]);
        return 2;
    }
    return rc;
}
