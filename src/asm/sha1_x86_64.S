/* SPDX-License-Identifier: GPL-3.0-only */
/* Hardware SHA-NI x86_64 SHA-1 block compression (Intel SHA Extensions algorithm).
 * Algorithm derived from Intel's dual BSD/GPLv2 sample used in Linux sha1_ni_asm.S.
 *
 * void smg_sha1_shani_x86_64(uint32_t state[5], const uint8_t *data, size_t blocks);
 * state is A,B,C,D,E as five host-endian uint32_t words.
 */
.intel_syntax noprefix

.section .rodata
.p2align 4
.Lsha1_bswap:
    .octa 0x000102030405060708090a0b0c0d0e0f
.Lsha1_upper:
    .octa 0xFFFFFFFF000000000000000000000000

.text
.globl smg_sha1_shani_x86_64
.type smg_sha1_shani_x86_64, @function
.p2align 4
smg_sha1_shani_x86_64:
    /* rdi=state, rsi=data, rdx=blocks */
    push    rbp
    mov     rbp, rsp
    sub     rsp, 32
    and     rsp, -16

    test    rdx, rdx
    jz      .Ldone
    shl     rdx, 6                  /* bytes */
    add     rdx, rsi                /* end pointer */

    pinsrd  xmm1, dword ptr [rdi + 16], 3
    movdqu  xmm0, [rdi]
    pand    xmm1, [rip + .Lsha1_upper]
    pshufd  xmm0, xmm0, 0x1B
    movdqa  xmm7, [rip + .Lsha1_bswap]

.p2align 4
.Lloop:
    movdqa  [rsp], xmm1             /* save E0 */
    movdqa  [rsp + 16], xmm0        /* save ABCD */

    /* Rounds 0-3 */
    movdqu  xmm3, [rsi]
    pshufb  xmm3, xmm7
    paddd   xmm1, xmm3
    movdqa  xmm2, xmm0
    sha1rnds4 xmm0, xmm1, 0

    /* Rounds 4-7 */
    movdqu  xmm4, [rsi + 16]
    pshufb  xmm4, xmm7
    sha1nexte xmm2, xmm4
    movdqa  xmm1, xmm0
    sha1rnds4 xmm0, xmm2, 0
    sha1msg1 xmm3, xmm4

    /* Rounds 8-11 */
    movdqu  xmm5, [rsi + 32]
    pshufb  xmm5, xmm7
    sha1nexte xmm1, xmm5
    movdqa  xmm2, xmm0
    sha1rnds4 xmm0, xmm1, 0
    sha1msg1 xmm4, xmm5
    pxor    xmm3, xmm5

    /* Rounds 12-15 */
    movdqu  xmm6, [rsi + 48]
    pshufb  xmm6, xmm7
    sha1nexte xmm2, xmm6
    movdqa  xmm1, xmm0
    sha1msg2 xmm3, xmm6
    sha1rnds4 xmm0, xmm2, 0
    sha1msg1 xmm5, xmm6
    pxor    xmm4, xmm6

    /* Rounds 16-19 */
    sha1nexte xmm1, xmm3
    movdqa  xmm2, xmm0
    sha1msg2 xmm4, xmm3
    sha1rnds4 xmm0, xmm1, 0
    sha1msg1 xmm6, xmm3
    pxor    xmm5, xmm3

    /* Rounds 20-23 */
    sha1nexte xmm2, xmm4
    movdqa  xmm1, xmm0
    sha1msg2 xmm5, xmm4
    sha1rnds4 xmm0, xmm2, 1
    sha1msg1 xmm3, xmm4
    pxor    xmm6, xmm4

    /* Rounds 24-27 */
    sha1nexte xmm1, xmm5
    movdqa  xmm2, xmm0
    sha1msg2 xmm6, xmm5
    sha1rnds4 xmm0, xmm1, 1
    sha1msg1 xmm4, xmm5
    pxor    xmm3, xmm5

    /* Rounds 28-31 */
    sha1nexte xmm2, xmm6
    movdqa  xmm1, xmm0
    sha1msg2 xmm3, xmm6
    sha1rnds4 xmm0, xmm2, 1
    sha1msg1 xmm5, xmm6
    pxor    xmm4, xmm6

    /* Rounds 32-35 */
    sha1nexte xmm1, xmm3
    movdqa  xmm2, xmm0
    sha1msg2 xmm4, xmm3
    sha1rnds4 xmm0, xmm1, 1
    sha1msg1 xmm6, xmm3
    pxor    xmm5, xmm3

    /* Rounds 36-39 */
    sha1nexte xmm2, xmm4
    movdqa  xmm1, xmm0
    sha1msg2 xmm5, xmm4
    sha1rnds4 xmm0, xmm2, 1
    sha1msg1 xmm3, xmm4
    pxor    xmm6, xmm4

    /* Rounds 40-43 */
    sha1nexte xmm1, xmm5
    movdqa  xmm2, xmm0
    sha1msg2 xmm6, xmm5
    sha1rnds4 xmm0, xmm1, 2
    sha1msg1 xmm4, xmm5
    pxor    xmm3, xmm5

    /* Rounds 44-47 */
    sha1nexte xmm2, xmm6
    movdqa  xmm1, xmm0
    sha1msg2 xmm3, xmm6
    sha1rnds4 xmm0, xmm2, 2
    sha1msg1 xmm5, xmm6
    pxor    xmm4, xmm6

    /* Rounds 48-51 */
    sha1nexte xmm1, xmm3
    movdqa  xmm2, xmm0
    sha1msg2 xmm4, xmm3
    sha1rnds4 xmm0, xmm1, 2
    sha1msg1 xmm6, xmm3
    pxor    xmm5, xmm3

    /* Rounds 52-55 */
    sha1nexte xmm2, xmm4
    movdqa  xmm1, xmm0
    sha1msg2 xmm5, xmm4
    sha1rnds4 xmm0, xmm2, 2
    sha1msg1 xmm3, xmm4
    pxor    xmm6, xmm4

    /* Rounds 56-59 */
    sha1nexte xmm1, xmm5
    movdqa  xmm2, xmm0
    sha1msg2 xmm6, xmm5
    sha1rnds4 xmm0, xmm1, 2
    sha1msg1 xmm4, xmm5
    pxor    xmm3, xmm5

    /* Rounds 60-63 */
    sha1nexte xmm2, xmm6
    movdqa  xmm1, xmm0
    sha1msg2 xmm3, xmm6
    sha1rnds4 xmm0, xmm2, 3
    sha1msg1 xmm5, xmm6
    pxor    xmm4, xmm6

    /* Rounds 64-67 */
    sha1nexte xmm1, xmm3
    movdqa  xmm2, xmm0
    sha1msg2 xmm4, xmm3
    sha1rnds4 xmm0, xmm1, 3
    sha1msg1 xmm6, xmm3
    pxor    xmm5, xmm3

    /* Rounds 68-71 */
    sha1nexte xmm2, xmm4
    movdqa  xmm1, xmm0
    sha1msg2 xmm5, xmm4
    sha1rnds4 xmm0, xmm2, 3
    pxor    xmm6, xmm4

    /* Rounds 72-75 */
    sha1nexte xmm1, xmm5
    movdqa  xmm2, xmm0
    sha1msg2 xmm6, xmm5
    sha1rnds4 xmm0, xmm1, 3

    /* Rounds 76-79 */
    sha1nexte xmm2, xmm6
    movdqa  xmm1, xmm0
    sha1rnds4 xmm0, xmm2, 3

    sha1nexte xmm1, [rsp]
    paddd   xmm0, [rsp + 16]

    add     rsi, 64
    cmp     rsi, rdx
    jne     .Lloop

    pshufd  xmm0, xmm0, 0x1B
    movdqu  [rdi], xmm0
    pextrd  dword ptr [rdi + 16], xmm1, 3

.Ldone:
    mov     rsp, rbp
    pop     rbp
    ret
.size smg_sha1_shani_x86_64, .-smg_sha1_shani_x86_64

.section .note.GNU-stack,"",@progbits
