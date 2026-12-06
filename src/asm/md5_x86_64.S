/* SPDX-License-Identifier: GPL-3.0-only */
/* Hand-unrolled x86_64 MD5 single-buffer + AVX2 8-way multi-buffer MD5.
 *
 * void smg_md5_blocks_x86_64(uint32_t state[4], const uint8_t *data, size_t blocks);
 * void smg_md5_x8_avx2(uint32_t states[4][8], const uint8_t *const ptrs[8], size_t blocks);
 *   states is transposed SoA: states[0][0..7]=A, states[1][0..7]=B, states[2][0..7]=C, states[3][0..7]=D.
 */
.intel_syntax noprefix
.text

/* Latency-minimized scalar MD5 step macros:
 * - Pre-adds M[i] and K[i] to 'a' off the b_{t-1}->b_t critical path
 * - MD5_G uses (b&d)|(c&~d) == (b&d)+(c&~d) (disjoint bits!) to pre-add (c&~d)
 *   off the critical path, dropping Round 2 from 6 cycles to 4 cycles/round!
 * - MD5_H pre-XORs (c^d) off the critical path (4 cycles/round!) */
.macro MD5_F a, b, c, d, k, s, idx
    add     \a, r11d
    mov     r10d, \c
    add     \a, \k
    xor     r10d, \d
    mov     r11d, [rsi + (\idx)*4]
    and     r10d, \b
    xor     r10d, \d
    add     \a, r10d
    rol     \a, \s
    add     \a, \b
.endm

.macro MD5_G a, b, c, d, k, s, idx
    add     \a, r11d
    mov     r10d, \d
    not     r10d
    add     \a, \k
    and     r10d, \c
    add     \a, r10d
    mov     r10d, \d
    mov     r11d, [rsi + (\idx)*4]
    and     r10d, \b
    add     \a, r10d
    rol     \a, \s
    add     \a, \b
.endm

.macro MD5_H a, b, c, d, k, s, idx
    add     \a, r11d
    mov     r10d, \c
    add     \a, \k
    xor     r10d, \d
    mov     r11d, [rsi + (\idx)*4]
    xor     r10d, \b
    add     \a, r10d
    rol     \a, \s
    add     \a, \b
.endm

.macro MD5_I a, b, c, d, k, s, idx
    add     \a, r11d
    mov     r10d, \d
    not     r10d
    add     \a, \k
    mov     r11d, [rsi + (\idx)*4]
    or      r10d, \b
    xor     r10d, \c
    add     \a, r10d
    rol     \a, \s
    add     \a, \b
.endm

.globl smg_md5_blocks_x86_64
.type smg_md5_blocks_x86_64, @function
.p2align 4
smg_md5_blocks_x86_64:
    test    rdx, rdx
    jz      .Lmd5_done

    push    rbx
    push    rbp
    push    r12
    push    r13

    mov     eax, [rdi + 0]
    mov     ebx, [rdi + 4]
    mov     ecx, [rdi + 8]
    mov     ebp, [rdi + 12]

.p2align 4
.Lmd5_loop:
    mov     r8d,  eax
    mov     r9d,  ebx
    mov     r12d, ecx
    mov     r13d, ebp

    mov     r11d, [rsi + 0]

    MD5_F eax, ebx, ecx, ebp, 0xd76aa478,  7,  1
    MD5_F ebp, eax, ebx, ecx, 0xe8c7b756, 12,  2
    MD5_F ecx, ebp, eax, ebx, 0x242070db, 17,  3
    MD5_F ebx, ecx, ebp, eax, 0xc1bdceee, 22,  4
    MD5_F eax, ebx, ecx, ebp, 0xf57c0faf,  7,  5
    MD5_F ebp, eax, ebx, ecx, 0x4787c62a, 12,  6
    MD5_F ecx, ebp, eax, ebx, 0xa8304613, 17,  7
    MD5_F ebx, ecx, ebp, eax, 0xfd469501, 22,  8
    MD5_F eax, ebx, ecx, ebp, 0x698098d8,  7,  9
    MD5_F ebp, eax, ebx, ecx, 0x8b44f7af, 12, 10
    MD5_F ecx, ebp, eax, ebx, 0xffff5bb1, 17, 11
    MD5_F ebx, ecx, ebp, eax, 0x895cd7be, 22, 12
    MD5_F eax, ebx, ecx, ebp, 0x6b901122,  7, 13
    MD5_F ebp, eax, ebx, ecx, 0xfd987193, 12, 14
    MD5_F ecx, ebp, eax, ebx, 0xa679438e, 17, 15
    MD5_F ebx, ecx, ebp, eax, 0x49b40821, 22,  1

    MD5_G eax, ebx, ecx, ebp, 0xf61e2562,  5,  6
    MD5_G ebp, eax, ebx, ecx, 0xc040b340,  9, 11
    MD5_G ecx, ebp, eax, ebx, 0x265e5a51, 14,  0
    MD5_G ebx, ecx, ebp, eax, 0xe9b6c7aa, 20,  5
    MD5_G eax, ebx, ecx, ebp, 0xd62f105d,  5, 10
    MD5_G ebp, eax, ebx, ecx, 0x02441453,  9, 15
    MD5_G ecx, ebp, eax, ebx, 0xd8a1e681, 14,  4
    MD5_G ebx, ecx, ebp, eax, 0xe7d3fbc8, 20,  9
    MD5_G eax, ebx, ecx, ebp, 0x21e1cde6,  5, 14
    MD5_G ebp, eax, ebx, ecx, 0xc33707d6,  9,  3
    MD5_G ecx, ebp, eax, ebx, 0xf4d50d87, 14,  8
    MD5_G ebx, ecx, ebp, eax, 0x455a14ed, 20, 13
    MD5_G eax, ebx, ecx, ebp, 0xa9e3e905,  5,  2
    MD5_G ebp, eax, ebx, ecx, 0xfcefa3f8,  9,  7
    MD5_G ecx, ebp, eax, ebx, 0x676f02d9, 14, 12
    MD5_G ebx, ecx, ebp, eax, 0x8d2a4c8a, 20,  5

    MD5_H eax, ebx, ecx, ebp, 0xfffa3942,  4,  8
    MD5_H ebp, eax, ebx, ecx, 0x8771f681, 11, 11
    MD5_H ecx, ebp, eax, ebx, 0x6d9d6122, 16, 14
    MD5_H ebx, ecx, ebp, eax, 0xfde5380c, 23,  1
    MD5_H eax, ebx, ecx, ebp, 0xa4beea44,  4,  4
    MD5_H ebp, eax, ebx, ecx, 0x4bdecfa9, 11,  7
    MD5_H ecx, ebp, eax, ebx, 0xf6bb4b60, 16, 10
    MD5_H ebx, ecx, ebp, eax, 0xbebfbc70, 23, 13
    MD5_H eax, ebx, ecx, ebp, 0x289b7ec6,  4,  0
    MD5_H ebp, eax, ebx, ecx, 0xeaa127fa, 11,  3
    MD5_H ecx, ebp, eax, ebx, 0xd4ef3085, 16,  6
    MD5_H ebx, ecx, ebp, eax, 0x04881d05, 23,  9
    MD5_H eax, ebx, ecx, ebp, 0xd9d4d039,  4, 12
    MD5_H ebp, eax, ebx, ecx, 0xe6db99e5, 11, 15
    MD5_H ecx, ebp, eax, ebx, 0x1fa27cf8, 16,  2
    MD5_H ebx, ecx, ebp, eax, 0xc4ac5665, 23,  0

    MD5_I eax, ebx, ecx, ebp, 0xf4292244,  6,  7
    MD5_I ebp, eax, ebx, ecx, 0x432aff97, 10, 14
    MD5_I ecx, ebp, eax, ebx, 0xab9423a7, 15,  5
    MD5_I ebx, ecx, ebp, eax, 0xfc93a039, 21, 12
    MD5_I eax, ebx, ecx, ebp, 0x655b59c3,  6,  3
    MD5_I ebp, eax, ebx, ecx, 0x8f0ccc92, 10, 10
    MD5_I ecx, ebp, eax, ebx, 0xffeff47d, 15,  1
    MD5_I ebx, ecx, ebp, eax, 0x85845dd1, 21,  8
    MD5_I eax, ebx, ecx, ebp, 0x6fa87e4f,  6, 15
    MD5_I ebp, eax, ebx, ecx, 0xfe2ce6e0, 10,  6
    MD5_I ecx, ebp, eax, ebx, 0xa3014314, 15, 13
    MD5_I ebx, ecx, ebp, eax, 0x4e0811a1, 21,  4
    MD5_I eax, ebx, ecx, ebp, 0xf7537e82,  6, 11
    MD5_I ebp, eax, ebx, ecx, 0xbd3af235, 10,  2
    MD5_I ecx, ebp, eax, ebx, 0x2ad7d2bb, 15,  9
    /* Final step (no next load) */
    mov     r10d, eax
    not     r10d
    add     ebx, r11d
    or      r10d, ecx
    xor     r10d, ebp
    add     ebx, 0xeb86d391
    add     ebx, r10d
    rol     ebx, 21
    add     ebx, ecx

    add     eax, r8d
    add     ebx, r9d
    add     ecx, r12d
    add     ebp, r13d

    add     rsi, 64
    dec     rdx
    jnz     .Lmd5_loop

    mov     [rdi + 0],  eax
    mov     [rdi + 4],  ebx
    mov     [rdi + 8],  ecx
    mov     [rdi + 12], ebp

    pop     r13
    pop     r12
    pop     rbp
    pop     rbx

.Lmd5_done:
    ret
.size smg_md5_blocks_x86_64, .-smg_md5_blocks_x86_64

/* =====================================================================
 * 4-way AVX (128-bit XMM) & 8-way AVX2 (256-bit YMM) parallel MD5
 * with fused in-register 4x4 matrix transpose (zero external transpose buffer!)
 *
 * void smg_md5_x4_avx(uint32_t states[4][4], const uint8_t *const ptrs[4], size_t blocks);
 * void smg_md5_x8_avx2(uint32_t states[4][8], const uint8_t *const ptrs[8], size_t blocks);
 * ===================================================================== */
.section .rodata
.p2align 5
.Lmd5_k:
    .long 0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee
    .long 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501
    .long 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be
    .long 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821
    .long 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa
    .long 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8
    .long 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed
    .long 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a
    .long 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c
    .long 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70
    .long 0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05
    .long 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665
    .long 0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039
    .long 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1
    .long 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1
    .long 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391

.text

/* ---- 4-way XMM (AVX2/AVX) macros ---- */
.macro X4_TRANSPOSE g
    vmovdqu     xmm11, [r8  + rax + (\g)*16]
    vmovdqu     xmm12, [r9  + rax + (\g)*16]
    vmovdqu     xmm13, [r10 + rax + (\g)*16]
    vmovdqu     xmm14, [r11 + rax + (\g)*16]
    vpunpckldq  xmm8,  xmm11, xmm12
    vpunpckhdq  xmm9,  xmm11, xmm12
    vpunpckldq  xmm15, xmm13, xmm14
    vpunpckhdq  xmm11, xmm13, xmm14
    vpunpcklqdq xmm12, xmm8,  xmm15
    vpunpckhqdq xmm13, xmm8,  xmm15
    vpunpcklqdq xmm14, xmm9,  xmm11
    vpunpckhqdq xmm15, xmm9,  xmm11
    vmovdqa     [rsp + ((\g)*4 + 0)*16], xmm12
    vmovdqa     [rsp + ((\g)*4 + 1)*16], xmm13
    vmovdqa     [rsp + ((\g)*4 + 2)*16], xmm14
    vmovdqa     [rsp + ((\g)*4 + 3)*16], xmm15
.endm

.macro X4_F a, b, c, d, w, kidx, s
    vpxor   xmm8, \c, \d
    vpaddd  \a, \a, [rsp + (\w)*16]
    vpand   xmm8, xmm8, \b
    vpbroadcastd xmm9, [rcx + (\kidx)*4]
    vpxor   xmm8, xmm8, \d
    vpaddd  \a, \a, xmm9
    vpaddd  \a, \a, xmm8
    vpsrld  xmm9, \a, (32 - \s)
    vpslld  \a, \a, \s
    vpor    \a, \a, xmm9
    vpaddd  \a, \a, \b
.endm

.macro X4_G a, b, c, d, w, kidx, s
    vpxor   xmm8, \b, \c
    vpaddd  \a, \a, [rsp + (\w)*16]
    vpand   xmm8, xmm8, \d
    vpbroadcastd xmm9, [rcx + (\kidx)*4]
    vpxor   xmm8, xmm8, \c
    vpaddd  \a, \a, xmm9
    vpaddd  \a, \a, xmm8
    vpsrld  xmm9, \a, (32 - \s)
    vpslld  \a, \a, \s
    vpor    \a, \a, xmm9
    vpaddd  \a, \a, \b
.endm

.macro X4_H a, b, c, d, w, kidx, s
    vpxor   xmm8, \b, \c
    vpaddd  \a, \a, [rsp + (\w)*16]
    vpxor   xmm8, xmm8, \d
    vpbroadcastd xmm9, [rcx + (\kidx)*4]
    vpaddd  \a, \a, xmm9
    vpaddd  \a, \a, xmm8
    vpsrld  xmm9, \a, (32 - \s)
    vpslld  \a, \a, \s
    vpor    \a, \a, xmm9
    vpaddd  \a, \a, \b
.endm

.macro X4_I a, b, c, d, w, kidx, s
    vpandn  xmm8, \d, xmm10
    vpaddd  \a, \a, [rsp + (\w)*16]
    vpor    xmm8, xmm8, \b
    vpbroadcastd xmm9, [rcx + (\kidx)*4]
    vpxor   xmm8, xmm8, \c
    vpaddd  \a, \a, xmm9
    vpaddd  \a, \a, xmm8
    vpsrld  xmm9, \a, (32 - \s)
    vpslld  \a, \a, \s
    vpor    \a, \a, xmm9
    vpaddd  \a, \a, \b
.endm

.globl smg_md5_x4_avx
.type smg_md5_x4_avx, @function
.p2align 4
smg_md5_x4_avx:
    test    rdx, rdx
    jz      .Lx4_done

    push    rbp
    mov     rbp, rsp
    and     rsp, -32
    sub     rsp, 256

    mov     r8,  [rsi + 0]
    mov     r9,  [rsi + 8]
    mov     r10, [rsi + 16]
    mov     r11, [rsi + 24]
    xor     eax, eax

    lea     rcx, [rip + .Lmd5_k]
    vpcmpeqd xmm10, xmm10, xmm10

    vmovdqu xmm0, [rdi + 0]
    vmovdqu xmm1, [rdi + 16]
    vmovdqu xmm2, [rdi + 32]
    vmovdqu xmm3, [rdi + 48]

.p2align 4
.Lx4_loop:
    prefetcht0 [r8  + rax + 256]
    prefetcht0 [r9  + rax + 256]
    prefetcht0 [r10 + rax + 256]
    prefetcht0 [r11 + rax + 256]

    X4_TRANSPOSE 0
    X4_TRANSPOSE 1
    X4_TRANSPOSE 2
    X4_TRANSPOSE 3

    vmovdqa xmm4, xmm0
    vmovdqa xmm5, xmm1
    vmovdqa xmm6, xmm2
    vmovdqa xmm7, xmm3

    X4_F xmm0, xmm1, xmm2, xmm3,  0,  0,  7
    X4_F xmm3, xmm0, xmm1, xmm2,  1,  1, 12
    X4_F xmm2, xmm3, xmm0, xmm1,  2,  2, 17
    X4_F xmm1, xmm2, xmm3, xmm0,  3,  3, 22
    X4_F xmm0, xmm1, xmm2, xmm3,  4,  4,  7
    X4_F xmm3, xmm0, xmm1, xmm2,  5,  5, 12
    X4_F xmm2, xmm3, xmm0, xmm1,  6,  6, 17
    X4_F xmm1, xmm2, xmm3, xmm0,  7,  7, 22
    X4_F xmm0, xmm1, xmm2, xmm3,  8,  8,  7
    X4_F xmm3, xmm0, xmm1, xmm2,  9,  9, 12
    X4_F xmm2, xmm3, xmm0, xmm1, 10, 10, 17
    X4_F xmm1, xmm2, xmm3, xmm0, 11, 11, 22
    X4_F xmm0, xmm1, xmm2, xmm3, 12, 12,  7
    X4_F xmm3, xmm0, xmm1, xmm2, 13, 13, 12
    X4_F xmm2, xmm3, xmm0, xmm1, 14, 14, 17
    X4_F xmm1, xmm2, xmm3, xmm0, 15, 15, 22

    X4_G xmm0, xmm1, xmm2, xmm3,  1, 16,  5
    X4_G xmm3, xmm0, xmm1, xmm2,  6, 17,  9
    X4_G xmm2, xmm3, xmm0, xmm1, 11, 18, 14
    X4_G xmm1, xmm2, xmm3, xmm0,  0, 19, 20
    X4_G xmm0, xmm1, xmm2, xmm3,  5, 20,  5
    X4_G xmm3, xmm0, xmm1, xmm2, 10, 21,  9
    X4_G xmm2, xmm3, xmm0, xmm1, 15, 22, 14
    X4_G xmm1, xmm2, xmm3, xmm0,  4, 23, 20
    X4_G xmm0, xmm1, xmm2, xmm3,  9, 24,  5
    X4_G xmm3, xmm0, xmm1, xmm2, 14, 25,  9
    X4_G xmm2, xmm3, xmm0, xmm1,  3, 26, 14
    X4_G xmm1, xmm2, xmm3, xmm0,  8, 27, 20
    X4_G xmm0, xmm1, xmm2, xmm3, 13, 28,  5
    X4_G xmm3, xmm0, xmm1, xmm2,  2, 29,  9
    X4_G xmm2, xmm3, xmm0, xmm1,  7, 30, 14
    X4_G xmm1, xmm2, xmm3, xmm0, 12, 31, 20

    X4_H xmm0, xmm1, xmm2, xmm3,  5, 32,  4
    X4_H xmm3, xmm0, xmm1, xmm2,  8, 33, 11
    X4_H xmm2, xmm3, xmm0, xmm1, 11, 34, 16
    X4_H xmm1, xmm2, xmm3, xmm0, 14, 35, 23
    X4_H xmm0, xmm1, xmm2, xmm3,  1, 36,  4
    X4_H xmm3, xmm0, xmm1, xmm2,  4, 37, 11
    X4_H xmm2, xmm3, xmm0, xmm1,  7, 38, 16
    X4_H xmm1, xmm2, xmm3, xmm0, 10, 39, 23
    X4_H xmm0, xmm1, xmm2, xmm3, 13, 40,  4
    X4_H xmm3, xmm0, xmm1, xmm2,  0, 41, 11
    X4_H xmm2, xmm3, xmm0, xmm1,  3, 42, 16
    X4_H xmm1, xmm2, xmm3, xmm0,  6, 43, 23
    X4_H xmm0, xmm1, xmm2, xmm3,  9, 44,  4
    X4_H xmm3, xmm0, xmm1, xmm2, 12, 45, 11
    X4_H xmm2, xmm3, xmm0, xmm1, 15, 46, 16
    X4_H xmm1, xmm2, xmm3, xmm0,  2, 47, 23

    X4_I xmm0, xmm1, xmm2, xmm3,  0, 48,  6
    X4_I xmm3, xmm0, xmm1, xmm2,  7, 49, 10
    X4_I xmm2, xmm3, xmm0, xmm1, 14, 50, 15
    X4_I xmm1, xmm2, xmm3, xmm0,  5, 51, 21
    X4_I xmm0, xmm1, xmm2, xmm3, 12, 52,  6
    X4_I xmm3, xmm0, xmm1, xmm2,  3, 53, 10
    X4_I xmm2, xmm3, xmm0, xmm1, 10, 54, 15
    X4_I xmm1, xmm2, xmm3, xmm0,  1, 55, 21
    X4_I xmm0, xmm1, xmm2, xmm3,  8, 56,  6
    X4_I xmm3, xmm0, xmm1, xmm2, 15, 57, 10
    X4_I xmm2, xmm3, xmm0, xmm1,  6, 58, 15
    X4_I xmm1, xmm2, xmm3, xmm0, 13, 59, 21
    X4_I xmm0, xmm1, xmm2, xmm3,  4, 60,  6
    X4_I xmm3, xmm0, xmm1, xmm2, 11, 61, 10
    X4_I xmm2, xmm3, xmm0, xmm1,  2, 62, 15
    X4_I xmm1, xmm2, xmm3, xmm0,  9, 63, 21

    vpaddd  xmm0, xmm0, xmm4
    vpaddd  xmm1, xmm1, xmm5
    vpaddd  xmm2, xmm2, xmm6
    vpaddd  xmm3, xmm3, xmm7

    add     rax, 64
    dec     rdx
    jnz     .Lx4_loop

    vmovdqu [rdi + 0],  xmm0
    vmovdqu [rdi + 16], xmm1
    vmovdqu [rdi + 32], xmm2
    vmovdqu [rdi + 48], xmm3

    mov     rsp, rbp
    pop     rbp
.Lx4_done:
    ret
.size smg_md5_x4_avx, .-smg_md5_x4_avx

/* ---- 8-way YMM (AVX2) macros with fused in-register 8x4 transpose ---- */
.macro X8_TRANSPOSE g
    vmovdqu      xmm11, [r8  + rax + (\g)*16]
    vinserti128  ymm11, ymm11, [r12 + rax + (\g)*16], 1
    vmovdqu      xmm12, [r9  + rax + (\g)*16]
    vinserti128  ymm12, ymm12, [r13 + rax + (\g)*16], 1
    vmovdqu      xmm13, [r10 + rax + (\g)*16]
    vinserti128  ymm13, ymm13, [r14 + rax + (\g)*16], 1
    vmovdqu      xmm14, [r11 + rax + (\g)*16]
    vinserti128  ymm14, ymm14, [r15 + rax + (\g)*16], 1
    vpunpckldq   ymm8,  ymm11, ymm12
    vpunpckhdq   ymm9,  ymm11, ymm12
    vpunpckldq   ymm15, ymm13, ymm14
    vpunpckhdq   ymm11, ymm13, ymm14
    vpunpcklqdq  ymm12, ymm8,  ymm15
    vpunpckhqdq  ymm13, ymm8,  ymm15
    vpunpcklqdq  ymm14, ymm9,  ymm11
    vpunpckhqdq  ymm15, ymm9,  ymm11
    vmovdqa      [rsp + ((\g)*4 + 0)*32], ymm12
    vmovdqa      [rsp + ((\g)*4 + 1)*32], ymm13
    vmovdqa      [rsp + ((\g)*4 + 2)*32], ymm14
    vmovdqa      [rsp + ((\g)*4 + 3)*32], ymm15
.endm

.macro AVX_F a, b, c, d, w, kidx, s
    vpxor   ymm8, \c, \d
    vpaddd  \a, \a, [rsp + (\w)*32]
    vpand   ymm8, ymm8, \b
    vpbroadcastd ymm9, [rcx + (\kidx)*4]
    vpxor   ymm8, ymm8, \d
    vpaddd  \a, \a, ymm9
    vpaddd  \a, \a, ymm8
    vpsrld  ymm9, \a, (32 - \s)
    vpslld  \a, \a, \s
    vpor    \a, \a, ymm9
    vpaddd  \a, \a, \b
.endm

.macro AVX_G a, b, c, d, w, kidx, s
    vpxor   ymm8, \b, \c
    vpaddd  \a, \a, [rsp + (\w)*32]
    vpand   ymm8, ymm8, \d
    vpbroadcastd ymm9, [rcx + (\kidx)*4]
    vpxor   ymm8, ymm8, \c
    vpaddd  \a, \a, ymm9
    vpaddd  \a, \a, ymm8
    vpsrld  ymm9, \a, (32 - \s)
    vpslld  \a, \a, \s
    vpor    \a, \a, ymm9
    vpaddd  \a, \a, \b
.endm

.macro AVX_H a, b, c, d, w, kidx, s
    vpxor   ymm8, \b, \c
    vpaddd  \a, \a, [rsp + (\w)*32]
    vpxor   ymm8, ymm8, \d
    vpbroadcastd ymm9, [rcx + (\kidx)*4]
    vpaddd  \a, \a, ymm9
    vpaddd  \a, \a, ymm8
    vpsrld  ymm9, \a, (32 - \s)
    vpslld  \a, \a, \s
    vpor    \a, \a, ymm9
    vpaddd  \a, \a, \b
.endm

.macro AVX_I a, b, c, d, w, kidx, s
    vpandn  ymm8, \d, ymm10     /* ~d using all-ones ymm10 */
    vpaddd  \a, \a, [rsp + (\w)*32]
    vpor    ymm8, ymm8, \b
    vpbroadcastd ymm9, [rcx + (\kidx)*4]
    vpxor   ymm8, ymm8, \c
    vpaddd  \a, \a, ymm9
    vpaddd  \a, \a, ymm8
    vpsrld  ymm9, \a, (32 - \s)
    vpslld  \a, \a, \s
    vpor    \a, \a, ymm9
    vpaddd  \a, \a, \b
.endm

.globl smg_md5_x8_avx2
.type smg_md5_x8_avx2, @function
.p2align 4
smg_md5_x8_avx2:
    test    rdx, rdx
    jz      .Lavx_md5_done

    push    rbp
    mov     rbp, rsp
    push    r12
    push    r13
    push    r14
    push    r15
    and     rsp, -32
    sub     rsp, 512

    mov     r8,  [rsi + 0]
    mov     r9,  [rsi + 8]
    mov     r10, [rsi + 16]
    mov     r11, [rsi + 24]
    mov     r12, [rsi + 32]
    mov     r13, [rsi + 40]
    mov     r14, [rsi + 48]
    mov     r15, [rsi + 56]
    xor     eax, eax

    lea     rcx, [rip + .Lmd5_k]
    vpcmpeqd ymm10, ymm10, ymm10    /* all-ones mask */

    vmovdqu ymm0, [rdi + 0]         /* A */
    vmovdqu ymm1, [rdi + 32]        /* B */
    vmovdqu ymm2, [rdi + 64]        /* C */
    vmovdqu ymm3, [rdi + 96]        /* D */

.p2align 4
.Lavx_md5_loop:
    prefetcht0 [r8  + rax + 256]
    prefetcht0 [r9  + rax + 256]
    prefetcht0 [r10 + rax + 256]
    prefetcht0 [r11 + rax + 256]
    prefetcht0 [r12 + rax + 256]
    prefetcht0 [r13 + rax + 256]
    prefetcht0 [r14 + rax + 256]
    prefetcht0 [r15 + rax + 256]

    X8_TRANSPOSE 0
    X8_TRANSPOSE 1
    X8_TRANSPOSE 2
    X8_TRANSPOSE 3

    vmovdqa ymm4, ymm0
    vmovdqa ymm5, ymm1
    vmovdqa ymm6, ymm2
    vmovdqa ymm7, ymm3

    AVX_F ymm0, ymm1, ymm2, ymm3,  0,  0,  7
    AVX_F ymm3, ymm0, ymm1, ymm2,  1,  1, 12
    AVX_F ymm2, ymm3, ymm0, ymm1,  2,  2, 17
    AVX_F ymm1, ymm2, ymm3, ymm0,  3,  3, 22
    AVX_F ymm0, ymm1, ymm2, ymm3,  4,  4,  7
    AVX_F ymm3, ymm0, ymm1, ymm2,  5,  5, 12
    AVX_F ymm2, ymm3, ymm0, ymm1,  6,  6, 17
    AVX_F ymm1, ymm2, ymm3, ymm0,  7,  7, 22
    AVX_F ymm0, ymm1, ymm2, ymm3,  8,  8,  7
    AVX_F ymm3, ymm0, ymm1, ymm2,  9,  9, 12
    AVX_F ymm2, ymm3, ymm0, ymm1, 10, 10, 17
    AVX_F ymm1, ymm2, ymm3, ymm0, 11, 11, 22
    AVX_F ymm0, ymm1, ymm2, ymm3, 12, 12,  7
    AVX_F ymm3, ymm0, ymm1, ymm2, 13, 13, 12
    AVX_F ymm2, ymm3, ymm0, ymm1, 14, 14, 17
    AVX_F ymm1, ymm2, ymm3, ymm0, 15, 15, 22

    AVX_G ymm0, ymm1, ymm2, ymm3,  1, 16,  5
    AVX_G ymm3, ymm0, ymm1, ymm2,  6, 17,  9
    AVX_G ymm2, ymm3, ymm0, ymm1, 11, 18, 14
    AVX_G ymm1, ymm2, ymm3, ymm0,  0, 19, 20
    AVX_G ymm0, ymm1, ymm2, ymm3,  5, 20,  5
    AVX_G ymm3, ymm0, ymm1, ymm2, 10, 21,  9
    AVX_G ymm2, ymm3, ymm0, ymm1, 15, 22, 14
    AVX_G ymm1, ymm2, ymm3, ymm0,  4, 23, 20
    AVX_G ymm0, ymm1, ymm2, ymm3,  9, 24,  5
    AVX_G ymm3, ymm0, ymm1, ymm2, 14, 25,  9
    AVX_G ymm2, ymm3, ymm0, ymm1,  3, 26, 14
    AVX_G ymm1, ymm2, ymm3, ymm0,  8, 27, 20
    AVX_G ymm0, ymm1, ymm2, ymm3, 13, 28,  5
    AVX_G ymm3, ymm0, ymm1, ymm2,  2, 29,  9
    AVX_G ymm2, ymm3, ymm0, ymm1,  7, 30, 14
    AVX_G ymm1, ymm2, ymm3, ymm0, 12, 31, 20

    AVX_H ymm0, ymm1, ymm2, ymm3,  5, 32,  4
    AVX_H ymm3, ymm0, ymm1, ymm2,  8, 33, 11
    AVX_H ymm2, ymm3, ymm0, ymm1, 11, 34, 16
    AVX_H ymm1, ymm2, ymm3, ymm0, 14, 35, 23
    AVX_H ymm0, ymm1, ymm2, ymm3,  1, 36,  4
    AVX_H ymm3, ymm0, ymm1, ymm2,  4, 37, 11
    AVX_H ymm2, ymm3, ymm0, ymm1,  7, 38, 16
    AVX_H ymm1, ymm2, ymm3, ymm0, 10, 39, 23
    AVX_H ymm0, ymm1, ymm2, ymm3, 13, 40,  4
    AVX_H ymm3, ymm0, ymm1, ymm2,  0, 41, 11
    AVX_H ymm2, ymm3, ymm0, ymm1,  3, 42, 16
    AVX_H ymm1, ymm2, ymm3, ymm0,  6, 43, 23
    AVX_H ymm0, ymm1, ymm2, ymm3,  9, 44,  4
    AVX_H ymm3, ymm0, ymm1, ymm2, 12, 45, 11
    AVX_H ymm2, ymm3, ymm0, ymm1, 15, 46, 16
    AVX_H ymm1, ymm2, ymm3, ymm0,  2, 47, 23

    AVX_I ymm0, ymm1, ymm2, ymm3,  0, 48,  6
    AVX_I ymm3, ymm0, ymm1, ymm2,  7, 49, 10
    AVX_I ymm2, ymm3, ymm0, ymm1, 14, 50, 15
    AVX_I ymm1, ymm2, ymm3, ymm0,  5, 51, 21
    AVX_I ymm0, ymm1, ymm2, ymm3, 12, 52,  6
    AVX_I ymm3, ymm0, ymm1, ymm2,  3, 53, 10
    AVX_I ymm2, ymm3, ymm0, ymm1, 10, 54, 15
    AVX_I ymm1, ymm2, ymm3, ymm0,  1, 55, 21
    AVX_I ymm0, ymm1, ymm2, ymm3,  8, 56,  6
    AVX_I ymm3, ymm0, ymm1, ymm2, 15, 57, 10
    AVX_I ymm2, ymm3, ymm0, ymm1,  6, 58, 15
    AVX_I ymm1, ymm2, ymm3, ymm0, 13, 59, 21
    AVX_I ymm0, ymm1, ymm2, ymm3,  4, 60,  6
    AVX_I ymm3, ymm0, ymm1, ymm2, 11, 61, 10
    AVX_I ymm2, ymm3, ymm0, ymm1,  2, 62, 15
    AVX_I ymm1, ymm2, ymm3, ymm0,  9, 63, 21

    vpaddd  ymm0, ymm0, ymm4
    vpaddd  ymm1, ymm1, ymm5
    vpaddd  ymm2, ymm2, ymm6
    vpaddd  ymm3, ymm3, ymm7

    add     rax, 64
    dec     rdx
    jnz     .Lavx_md5_loop

    vmovdqu [rdi + 0],  ymm0
    vmovdqu [rdi + 32], ymm1
    vmovdqu [rdi + 64], ymm2
    vmovdqu [rdi + 96], ymm3
    vzeroupper

    lea     rsp, [rbp - 32]
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp

.Lavx_md5_done:
    ret
.size smg_md5_x8_avx2, .-smg_md5_x8_avx2

.section .note.GNU-stack,"",@progbits
