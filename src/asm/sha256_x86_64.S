/* SPDX-License-Identifier: GPL-3.0-only */
/* Hardware SHA-NI x86_64 SHA-256 block compression.
 * void smg_sha256_shani_x86_64(uint32_t state[8], const uint8_t *data, size_t blocks);
 */
.intel_syntax noprefix

.section .rodata
.p2align 4
.Lshani_bswap:
    .byte 3,2,1,0, 7,6,5,4, 11,10,9,8, 15,14,13,12

.p2align 6
.Lshani_k256:
    .long 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .long 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .long 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .long 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .long 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .long 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .long 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .long 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .long 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .long 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .long 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .long 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .long 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .long 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .long 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .long 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

.text
.globl smg_sha256_shani_x86_64
.type smg_sha256_shani_x86_64, @function
.p2align 4
smg_sha256_shani_x86_64:
    test    rdx, rdx
    jz      .Lshani_done

    lea     rcx, [rip + .Lshani_k256]
    movdqa  xmm9, [rip + .Lshani_bswap]

    /* Load state [A,B,C,D] and [E,F,G,H] -> STATE0=[F,E,B,A] (xmm1), STATE1=[H,G,D,C] (xmm2) */
    movdqu  xmm1, [rdi]
    movdqu  xmm2, [rdi + 16]
    pshufd  xmm1, xmm1, 0xB1    /* [B, A, D, C] */
    pshufd  xmm2, xmm2, 0x1B    /* [H, G, F, E] */
    movdqa  xmm3, xmm1
    palignr xmm1, xmm2, 8       /* [F, E, B, A] = ABEF */
    pblendw xmm2, xmm3, 0xF0    /* [H, G, D, C] = CDGH */

.p2align 4
.Lshani_block:
    movdqa  xmm7, xmm1          /* save ABEF */
    movdqa  xmm8, xmm2          /* save CDGH */

    /* Rounds 0-3 */
    movdqu  xmm3, [rsi + 0]
    pshufb  xmm3, xmm9
    movdqa  xmm0, xmm3
    paddd   xmm0, [rcx + 0]
    sha256rnds2 xmm2, xmm1
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2

    /* Rounds 4-7 */
    movdqu  xmm4, [rsi + 16]
    pshufb  xmm4, xmm9
    movdqa  xmm0, xmm4
    paddd   xmm0, [rcx + 16]
    sha256rnds2 xmm2, xmm1
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2
    sha256msg1 xmm3, xmm4

    /* Rounds 8-11 */
    movdqu  xmm5, [rsi + 32]
    pshufb  xmm5, xmm9
    movdqa  xmm0, xmm5
    paddd   xmm0, [rcx + 32]
    sha256rnds2 xmm2, xmm1
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2
    sha256msg1 xmm4, xmm5

    /* Rounds 12-15 */
    movdqu  xmm6, [rsi + 48]
    pshufb  xmm6, xmm9
    movdqa  xmm0, xmm6
    paddd   xmm0, [rcx + 48]
    sha256rnds2 xmm2, xmm1
    movdqa  xmm10, xmm6
    palignr xmm10, xmm5, 4
    paddd   xmm3, xmm10
    sha256msg2 xmm3, xmm6
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2
    sha256msg1 xmm5, xmm6

    /* Rounds 16-19 */
    movdqa  xmm0, xmm3
    paddd   xmm0, [rcx + 64]
    sha256rnds2 xmm2, xmm1
    movdqa  xmm10, xmm3
    palignr xmm10, xmm6, 4
    paddd   xmm4, xmm10
    sha256msg2 xmm4, xmm3
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2
    sha256msg1 xmm6, xmm3

    /* Rounds 20-23 */
    movdqa  xmm0, xmm4
    paddd   xmm0, [rcx + 80]
    sha256rnds2 xmm2, xmm1
    movdqa  xmm10, xmm4
    palignr xmm10, xmm3, 4
    paddd   xmm5, xmm10
    sha256msg2 xmm5, xmm4
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2
    sha256msg1 xmm3, xmm4

    /* Rounds 24-27 */
    movdqa  xmm0, xmm5
    paddd   xmm0, [rcx + 96]
    sha256rnds2 xmm2, xmm1
    movdqa  xmm10, xmm5
    palignr xmm10, xmm4, 4
    paddd   xmm6, xmm10
    sha256msg2 xmm6, xmm5
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2
    sha256msg1 xmm4, xmm5

    /* Rounds 28-31 */
    movdqa  xmm0, xmm6
    paddd   xmm0, [rcx + 112]
    sha256rnds2 xmm2, xmm1
    movdqa  xmm10, xmm6
    palignr xmm10, xmm5, 4
    paddd   xmm3, xmm10
    sha256msg2 xmm3, xmm6
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2
    sha256msg1 xmm5, xmm6

    /* Rounds 32-35 */
    movdqa  xmm0, xmm3
    paddd   xmm0, [rcx + 128]
    sha256rnds2 xmm2, xmm1
    movdqa  xmm10, xmm3
    palignr xmm10, xmm6, 4
    paddd   xmm4, xmm10
    sha256msg2 xmm4, xmm3
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2
    sha256msg1 xmm6, xmm3

    /* Rounds 36-39 */
    movdqa  xmm0, xmm4
    paddd   xmm0, [rcx + 144]
    sha256rnds2 xmm2, xmm1
    movdqa  xmm10, xmm4
    palignr xmm10, xmm3, 4
    paddd   xmm5, xmm10
    sha256msg2 xmm5, xmm4
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2
    sha256msg1 xmm3, xmm4

    /* Rounds 40-43 */
    movdqa  xmm0, xmm5
    paddd   xmm0, [rcx + 160]
    sha256rnds2 xmm2, xmm1
    movdqa  xmm10, xmm5
    palignr xmm10, xmm4, 4
    paddd   xmm6, xmm10
    sha256msg2 xmm6, xmm5
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2
    sha256msg1 xmm4, xmm5

    /* Rounds 44-47 */
    movdqa  xmm0, xmm6
    paddd   xmm0, [rcx + 176]
    sha256rnds2 xmm2, xmm1
    movdqa  xmm10, xmm6
    palignr xmm10, xmm5, 4
    paddd   xmm3, xmm10
    sha256msg2 xmm3, xmm6
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2
    sha256msg1 xmm5, xmm6

    /* Rounds 48-51 */
    movdqa  xmm0, xmm3
    paddd   xmm0, [rcx + 192]
    sha256rnds2 xmm2, xmm1
    movdqa  xmm10, xmm3
    palignr xmm10, xmm6, 4
    paddd   xmm4, xmm10
    sha256msg2 xmm4, xmm3
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2
    sha256msg1 xmm6, xmm3

    /* Rounds 52-55 */
    movdqa  xmm0, xmm4
    paddd   xmm0, [rcx + 208]
    sha256rnds2 xmm2, xmm1
    movdqa  xmm10, xmm4
    palignr xmm10, xmm3, 4
    paddd   xmm5, xmm10
    sha256msg2 xmm5, xmm4
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2

    /* Rounds 56-59 */
    movdqa  xmm0, xmm5
    paddd   xmm0, [rcx + 224]
    sha256rnds2 xmm2, xmm1
    movdqa  xmm10, xmm5
    palignr xmm10, xmm4, 4
    paddd   xmm6, xmm10
    sha256msg2 xmm6, xmm5
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2

    /* Rounds 60-63 */
    movdqa  xmm0, xmm6
    paddd   xmm0, [rcx + 240]
    sha256rnds2 xmm2, xmm1
    pshufd  xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2

    paddd   xmm1, xmm7
    paddd   xmm2, xmm8

    add     rsi, 64
    dec     rdx
    jnz     .Lshani_block

    /* Store state back to [A,B,C,D,E,F,G,H] */
    pshufd  xmm1, xmm1, 0x1B    /* [A, B, E, F] */
    pshufd  xmm2, xmm2, 0x1B    /* [C, D, G, H] */
    movdqa  xmm3, xmm1
    punpcklqdq xmm3, xmm2       /* [A, B, C, D] */
    punpckhqdq xmm1, xmm2       /* [E, F, G, H] */
    movdqu  [rdi], xmm3
    movdqu  [rdi + 16], xmm1

.Lshani_done:
    ret
.size smg_sha256_shani_x86_64, .-smg_sha256_shani_x86_64

.section .note.GNU-stack,"",@progbits
