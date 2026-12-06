/* SPDX-License-Identifier: GPL-3.0-only */
#include "common/smg_types.h"

#include <pthread.h>
#if defined(__x86_64__) || defined(_M_X64)
#include <cpuid.h>
#endif

static smg_cpu_caps_t g_caps;
static pthread_once_t g_caps_once = PTHREAD_ONCE_INIT;

#if defined(__x86_64__)
static uint64_t read_xcr0(void) {
    uint32_t eax = 0, edx = 0;
    __asm__ __volatile__("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0));
    return ((uint64_t)edx << 32) | eax;
}
#endif

static void detect_caps(void) {
    memset(&g_caps, 0, sizeof(g_caps));
    const char *disable = getenv("SMG_DISABLE_SIMD");
    if (disable && disable[0] != '\0' && strcmp(disable, "0") != 0) {
        g_caps.simd_disabled = true;
        return;
    }

#if defined(__x86_64__)
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    unsigned int max_leaf = __get_cpuid_max(0, NULL);
    if (max_leaf >= 1 && __get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        g_caps.pclmulqdq = (ecx & (1u << 1)) != 0;
        g_caps.sse42     = (ecx & (1u << 20)) != 0;
        bool osxsave     = (ecx & (1u << 27)) != 0;
        bool avx         = (ecx & (1u << 28)) != 0;
        bool os_avx = false;
        if (osxsave && avx) {
            uint64_t xcr0 = read_xcr0();
            os_avx = (xcr0 & 0x6ULL) == 0x6ULL;
        }
        if (max_leaf >= 7 && __get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
            g_caps.avx2       = os_avx && ((ebx & (1u << 5)) != 0);
            g_caps.bmi2       = (ebx & (1u << 8)) != 0;
            g_caps.sha_ni     = (ebx & (1u << 29)) != 0;
            g_caps.vpclmulqdq = g_caps.avx2 && ((ecx & (1u << 10)) != 0);
        }
    }
#endif
}

const smg_cpu_caps_t *smg_cpu_caps(void) {
    pthread_once(&g_caps_once, detect_caps);
    return &g_caps;
}
