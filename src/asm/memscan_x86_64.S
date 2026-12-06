/* SPDX-License-Identifier: GPL-3.0-only */
/* High-speed AVX2 memory scan and overlapping LZ copy primitives:
 *
 * 1. const uint8_t *smg_memmem_avx2(const uint8_t *hay, size_t hlen,
 *                                   const uint8_t *needle, size_t nlen);
 *    First+last byte AVX2 filter, strict bounds (zero reads past hay+hlen).
 *
 * 2. size_t smg_find_e8e9_avx2(const uint8_t *buf, size_t len);
 *    Returns offset of first 0xE8 or 0xE9 byte in buf[0..len], or len if none.
 *
 * 3. void smg_copy_overlap_avx2(uint8_t *dst, const uint8_t *src, size_t len);
 *    LZ match copy where src < dst (may overlap closely, e.g. distance 1..31).
 */
.intel_syntax noprefix
.text

.globl smg_memmem_avx2
.type smg_memmem_avx2, @function
.p2align 4
smg_memmem_avx2:
    /* rdi=hay, rsi=hlen, rdx=needle, rcx=nlen */
    test    rcx, rcx
    jz      .Lmm_ret_hay
    cmp     rcx, rsi
    ja      .Lmm_ret_null
    cmp     rcx, 1
    je      .Lmm_single

    push    rbx
    push    r12
    push    r13
    push    r14

    mov     r8,  rsi
    sub     r8,  rcx                /* max_start = hlen - nlen */
    inc     r8                      /* count of valid start positions */
    mov     r9,  rcx
    dec     r9                      /* last_off = nlen - 1 */

    movzx   eax, byte ptr [rdx]
    vmovd   xmm0, eax
    vpbroadcastb ymm0, xmm0         /* broadcast first byte */

    movzx   eax, byte ptr [rdx + r9]
    vmovd   xmm1, eax
    vpbroadcastb ymm1, xmm1         /* broadcast last byte */

    xor     r10, r10                /* pos = 0 */
    mov     r11, r8
    cmp     r11, 32
    jb      .Lmm_scalar

    sub     r11, 32                 /* safe AVX2 limit: pos <= r8 - 32 */

.p2align 4
.Lmm_loop32:
    vpcmpeqb ymm2, ymm0, [rdi + r10]
    lea     rax, [rdi + r10]
    vpcmpeqb ymm3, ymm1, [rax + r9]
    vpand   ymm2, ymm2, ymm3
    vpmovmskb eax, ymm2
    test    eax, eax
    jnz     .Lmm_check_mask

    add     r10, 32
    cmp     r10, r11
    jbe     .Lmm_loop32
    jmp     .Lmm_scalar

.Lmm_check_mask:
    mov     ebx, eax
.Lmm_mask_iter:
    tzcnt   r12d, ebx
    lea     r13, [rdi + r10]
    add     r13, r12                /* candidate ptr */
    /* compare inner bytes [1 .. nlen-2] */
    mov     r14, 1
.Lmm_cmp:
    cmp     r14, r9
    jae     .Lmm_found
    movzx   eax, byte ptr [r13 + r14]
    cmp     al, byte ptr [rdx + r14]
    jne     .Lmm_next_bit
    inc     r14
    jmp     .Lmm_cmp

.Lmm_next_bit:
    blsr    ebx, ebx
    jnz     .Lmm_mask_iter

    add     r10, 32
    cmp     r10, r11
    jbe     .Lmm_loop32

.Lmm_scalar:
    cmp     r10, r8
    jae     .Lmm_not_found
    movzx   r12d, byte ptr [rdx]
.Lmm_sc_loop:
    cmp     byte ptr [rdi + r10], r12b
    jne     .Lmm_sc_next
    mov     r14, 1
.Lmm_sc_cmp:
    cmp     r14, rcx
    jae     .Lmm_sc_found
    lea     rax, [rdi + r10]
    movzx   ebx, byte ptr [rax + r14]
    cmp     bl, byte ptr [rdx + r14]
    jne     .Lmm_sc_next
    inc     r14
    jmp     .Lmm_sc_cmp
.Lmm_sc_next:
    inc     r10
    cmp     r10, r8
    jb      .Lmm_sc_loop

.Lmm_not_found:
    vzeroupper
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
.Lmm_ret_null:
    xor     eax, eax
    ret

.Lmm_found:
    mov     rax, r13
    vzeroupper
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

.Lmm_sc_found:
    lea     rax, [rdi + r10]
    vzeroupper
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

.Lmm_single:
    movzx   eax, byte ptr [rdx]
    xor     r10, r10
.Lmm_s1:
    cmp     r10, rsi
    jae     .Lmm_ret_null
    cmp     byte ptr [rdi + r10], al
    je      .Lmm_s1_hit
    inc     r10
    jmp     .Lmm_s1
.Lmm_s1_hit:
    lea     rax, [rdi + r10]
    ret

.Lmm_ret_hay:
    mov     rax, rdi
    ret
.size smg_memmem_avx2, .-smg_memmem_avx2


.globl smg_find_e8e9_avx2
.type smg_find_e8e9_avx2, @function
.p2align 4
smg_find_e8e9_avx2:
    /* rdi=buf, rsi=len -> returns index of first 0xE8 or 0xE9, or len */
    xor     rax, rax
    cmp     rsi, 32
    jb      .Le8_scalar

    mov     ecx, 0xE8E8E8E8
    vmovd   xmm0, ecx
    vpbroadcastd ymm0, xmm0
    mov     ecx, 0xFEFEFEFE
    vmovd   xmm1, ecx
    vpbroadcastd ymm1, xmm1

    mov     rdx, rsi
    sub     rdx, 32

.p2align 4
.Le8_loop:
    vpand   ymm2, ymm1, [rdi + rax] /* (byte & 0xFE) == 0xE8 matches 0xE8 and 0xE9! */
    vpcmpeqb ymm2, ymm2, ymm0
    vpmovmskb ecx, ymm2
    test    ecx, ecx
    jnz     .Le8_hit
    add     rax, 32
    cmp     rax, rdx
    jbe     .Le8_loop
    vzeroupper

.Le8_scalar:
    cmp     rax, rsi
    jae     .Le8_done
.Le8_sc_loop:
    movzx   ecx, byte ptr [rdi + rax]
    and     ecx, 0xFE
    cmp     ecx, 0xE8
    je      .Le8_done
    inc     rax
    cmp     rax, rsi
    jb      .Le8_sc_loop
.Le8_done:
    ret

.Le8_hit:
    tzcnt   ecx, ecx
    add     rax, rcx
    vzeroupper
    ret
.size smg_find_e8e9_avx2, .-smg_find_e8e9_avx2


.globl smg_copy_overlap_avx2
.type smg_copy_overlap_avx2, @function
.p2align 4
smg_copy_overlap_avx2:
    /* rdi=dst, rsi=src, rdx=len (src < dst guaranteed) */
    test    rdx, rdx
    jz      .Lco_done

    mov     rcx, rdi
    sub     rcx, rsi                /* dist = dst - src */
    cmp     rcx, 1
    je      .Lco_rle1

    cmp     rcx, 32
    jae     .Lco_fast32

    /* Small overlap (2 <= dist < 32): double the period cleanly until dist >= 32 */
    mov     r9, rsi                 /* pin base = orig_src */
.Lco_grow:
    cmp     rdx, rcx
    jb      .Lco_tail_bytes
    mov     r8, rcx
    mov     rsi, r9
.Lco_grow_copy:
    movzx   eax, byte ptr [rsi]
    mov     byte ptr [rdi], al
    inc     rsi
    inc     rdi
    dec     rdx
    dec     r8
    jnz     .Lco_grow_copy
    mov     rsi, r9                 /* dist = rdi - r9 has now doubled! */
    shl     rcx, 1
    cmp     rcx, 32
    jb      .Lco_grow
    jmp     .Lco_fast32

.Lco_rle1:
    movzx   eax, byte ptr [rsi]
    vmovd   xmm0, eax
    vpbroadcastb ymm0, xmm0
    cmp     rdx, 32
    jb      .Lco_rle1_sc
.p2align 4
.Lco_rle1_v:
    vmovdqu [rdi], ymm0
    add     rdi, 32
    sub     rdx, 32
    cmp     rdx, 32
    jae     .Lco_rle1_v
    vzeroupper
.Lco_rle1_sc:
    test    rdx, rdx
    jz      .Lco_done
    mov     rcx, rdx
    rep     stosb
    ret

.p2align 4
.Lco_fast32:
    cmp     rdx, 32
    jb      .Lco_tail_bytes
.Lco_v32:
    vmovdqu ymm0, [rsi]
    vmovdqu [rdi], ymm0
    add     rsi, 32
    add     rdi, 32
    sub     rdx, 32
    cmp     rdx, 32
    jae     .Lco_v32
    vzeroupper

.Lco_tail_bytes:
    test    rdx, rdx
    jz      .Lco_done
.Lco_tb_loop:
    movzx   eax, byte ptr [rsi]
    mov     byte ptr [rdi], al
    inc     rsi
    inc     rdi
    dec     rdx
    jnz     .Lco_tb_loop

.Lco_done:
    ret
.size smg_copy_overlap_avx2, .-smg_copy_overlap_avx2

.section .note.GNU-stack,"",@progbits
