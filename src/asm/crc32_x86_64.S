/* SPDX-License-Identifier: GPL-3.0-only */
/* x86_64 PCLMULQDQ (64B/iter) and VPCLMULQDQ/AVX2 (128B/iter) CRC-32 folding
 * Supports any reflected 32-bit CRC polynomial (IEEE 0xEDB88320, FitGirl 0x0895171B).
 *
 * uint32_t smg_crc32_pclmul_x86_64(uint32_t crc, const uint8_t *buf, size_t len, const smg_crc32_k_t *k);
 * uint32_t smg_crc32_vpclmul_x86_64(uint32_t crc, const uint8_t *buf, size_t len, const smg_crc32_k_t *k);
 *
 * Precondition: len >= 64 (pclmul) or len >= 128 (vpclmul), len % 16 == 0.
 * crc is pre-inverted (~initial), returns un-finalized CRC (~result).
 */
.intel_syntax noprefix
.text

/* k struct offsets:
 *  0: k512_lo   8: k512_hi
 * 16: k128_lo  24: k128_hi
 * 32: k32      40: pad
 * 48: mu       56: p33
 * 64: k1024_lo 72: k1024_hi
 */

.globl smg_crc32_pclmul_x86_64
.type smg_crc32_pclmul_x86_64, @function
.p2align 4
smg_crc32_pclmul_x86_64:
    movd    xmm8, edi
    movdqu  xmm0, [rsi]
    movdqu  xmm1, [rsi + 16]
    movdqu  xmm2, [rsi + 32]
    movdqu  xmm3, [rsi + 48]
    pxor    xmm0, xmm8

    add     rsi, 64
    sub     rdx, 64

    movdqa  xmm4, [rcx + 0]     /* {k512_lo, k512_hi} */
    movdqa  xmm5, [rcx + 16]    /* {k128_lo, k128_hi} */

    cmp     rdx, 64
    jb      .Lpclmul_fold4

.p2align 4
.Lpclmul_loop64:
    movdqa  xmm8, xmm0
    movdqa  xmm9, xmm1
    movdqa  xmm10, xmm2
    movdqa  xmm11, xmm3

    pclmulqdq xmm0, xmm4, 0x00
    pclmulqdq xmm8, xmm4, 0x11
    pclmulqdq xmm1, xmm4, 0x00
    pclmulqdq xmm9, xmm4, 0x11
    pclmulqdq xmm2, xmm4, 0x00
    pclmulqdq xmm10, xmm4, 0x11
    pclmulqdq xmm3, xmm4, 0x00
    pclmulqdq xmm11, xmm4, 0x11

    pxor    xmm0, xmm8
    pxor    xmm1, xmm9
    pxor    xmm2, xmm10
    pxor    xmm3, xmm11

    movdqu  xmm8, [rsi]
    movdqu  xmm9, [rsi + 16]
    movdqu  xmm10, [rsi + 32]
    movdqu  xmm11, [rsi + 48]

    pxor    xmm0, xmm8
    pxor    xmm1, xmm9
    pxor    xmm2, xmm10
    pxor    xmm3, xmm11

    add     rsi, 64
    sub     rdx, 64
    cmp     rdx, 64
    jae     .Lpclmul_loop64

.Lpclmul_fold4:
    /* Fold xmm0 -> xmm1 -> xmm2 -> xmm3 using k128 */
    movdqa  xmm8, xmm0
    pclmulqdq xmm0, xmm5, 0x00
    pclmulqdq xmm8, xmm5, 0x11
    pxor    xmm1, xmm0
    pxor    xmm1, xmm8

    movdqa  xmm8, xmm1
    pclmulqdq xmm1, xmm5, 0x00
    pclmulqdq xmm8, xmm5, 0x11
    pxor    xmm2, xmm1
    pxor    xmm2, xmm8

    movdqa  xmm8, xmm2
    pclmulqdq xmm2, xmm5, 0x00
    pclmulqdq xmm8, xmm5, 0x11
    pxor    xmm3, xmm2
    pxor    xmm3, xmm8

    /* Process remaining 16-byte chunks */
    cmp     rdx, 16
    jb      .Lpclmul_reduce

.p2align 4
.Lpclmul_loop16:
    movdqa  xmm8, xmm3
    pclmulqdq xmm3, xmm5, 0x00
    pclmulqdq xmm8, xmm5, 0x11
    movdqu  xmm9, [rsi]
    pxor    xmm3, xmm8
    pxor    xmm3, xmm9
    add     rsi, 16
    sub     rdx, 16
    cmp     rdx, 16
    jae     .Lpclmul_loop16

.Lpclmul_reduce:
    /* 128-bit xmm3 -> 96-bit: clmul(xmm3.lo, k128_hi) ^ xmm3.hi */
    movdqa  xmm0, xmm3
    pclmulqdq xmm0, xmm5, 0x10
    psrldq  xmm3, 8
    pxor    xmm0, xmm3

    /* 96-bit -> 64-bit: clmul(t & 0xffffffff, k32) ^ (t >> 32) */
    movdqa  xmm6, [rcx + 32]    /* {k32, 0} */
    movdqa  xmm7, [rcx + 48]    /* {mu, p33} */
    movd    eax, xmm0
    movd    xmm1, eax
    psrldq  xmm0, 4
    pclmulqdq xmm1, xmm6, 0x00
    pxor    xmm0, xmm1

    /* Barrett reduction: q = (t64.lo32 * mu).lo32; r = ((q * p33) ^ t64) >> 32 */
    movd    eax, xmm0
    movd    xmm1, eax
    pclmulqdq xmm1, xmm7, 0x00
    movd    eax, xmm1
    movd    xmm1, eax
    pclmulqdq xmm1, xmm7, 0x10
    pxor    xmm0, xmm1
    pextrd  eax, xmm0, 1
    ret
.size smg_crc32_pclmul_x86_64, .-smg_crc32_pclmul_x86_64


.globl smg_crc32_vpclmul_x86_64
.type smg_crc32_vpclmul_x86_64, @function
.p2align 4
smg_crc32_vpclmul_x86_64:
    vmovd   xmm8, edi
    vmovdqu ymm0, [rsi]
    vmovdqu ymm1, [rsi + 32]
    vmovdqu ymm2, [rsi + 64]
    vmovdqu ymm3, [rsi + 96]
    vpxor   ymm0, ymm0, ymm8

    add     rsi, 128
    sub     rdx, 128

    vbroadcasti128 ymm4, [rcx + 64] /* {k1024_lo, k1024_hi} x2 */

    cmp     rdx, 128
    jb      .Lvpclmul_fold8

.p2align 4
.Lvpclmul_loop128:
    prefetcht0 [rsi + 512]
    vpclmulqdq ymm8,  ymm0, ymm4, 0x00
    vpclmulqdq ymm0,  ymm0, ymm4, 0x11
    vpclmulqdq ymm9,  ymm1, ymm4, 0x00
    vpclmulqdq ymm1,  ymm1, ymm4, 0x11
    vpclmulqdq ymm10, ymm2, ymm4, 0x00
    vpclmulqdq ymm2,  ymm2, ymm4, 0x11
    vpclmulqdq ymm11, ymm3, ymm4, 0x00
    vpclmulqdq ymm3,  ymm3, ymm4, 0x11

    vpxor   ymm0, ymm0, ymm8
    vpxor   ymm1, ymm1, ymm9
    vpxor   ymm2, ymm2, ymm10
    vpxor   ymm3, ymm3, ymm11

    vpxor   ymm0, ymm0, [rsi]
    vpxor   ymm1, ymm1, [rsi + 32]
    vpxor   ymm2, ymm2, [rsi + 64]
    vpxor   ymm3, ymm3, [rsi + 96]

    add     rsi, 128
    sub     rdx, 128
    cmp     rdx, 128
    jae     .Lvpclmul_loop128

.Lvpclmul_fold8:
    /* Fold 8x128 -> 4x128 using k512 */
    vbroadcasti128 ymm4, [rcx + 0]  /* {k512_lo, k512_hi} x2 */
    vpclmulqdq ymm8, ymm0, ymm4, 0x00
    vpclmulqdq ymm0, ymm0, ymm4, 0x11
    vpclmulqdq ymm9, ymm1, ymm4, 0x00
    vpclmulqdq ymm1, ymm1, ymm4, 0x11

    vpxor   ymm2, ymm2, ymm8
    vpxor   ymm2, ymm2, ymm0
    vpxor   ymm3, ymm3, ymm9
    vpxor   ymm3, ymm3, ymm1

    /* Extract 4x128 lanes into xmm0..xmm3 */
    vmovdqa     xmm0, xmm2
    vextracti128 xmm1, ymm2, 1
    vmovdqa     xmm2, xmm3
    vextracti128 xmm3, ymm3, 1
    vzeroupper

    movdqa  xmm4, [rcx + 0]
    movdqa  xmm5, [rcx + 16]
    cmp     rdx, 64
    jae     .Lpclmul_loop64
    jmp     .Lpclmul_fold4
.size smg_crc32_vpclmul_x86_64, .-smg_crc32_vpclmul_x86_64

.section .note.GNU-stack,"",@progbits
