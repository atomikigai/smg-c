/* SPDX-License-Identifier: GPL-3.0-only */
/* Agentic candidate: SWAR e8/e9 detect + tzcnt byte index. */
.intel_syntax noprefix
.text
.globl swar_e8e9
.type swar_e8e9, @function
.p2align 4
swar_e8e9:
    /* Hot path tuned for "no match" (common): fewer uops after mask. */
    mov     rax, rdi
    movabs  rdx, 0xE8E8E8E8E8E8E8E8
    movabs  rcx, 0xE9E9E9E9E9E9E9E9
    xor     rdx, rax
    xor     rcx, rax
    movabs  r8, 0x0101010101010101
    mov     r9, rdx
    sub     r9, r8
    mov     r10, rcx
    sub     r10, r8
    andn    rdx, rdx, r9            /* (~x) & (x-ones) */
    andn    rcx, rcx, r10
    movabs  r8, 0x8080808080808080
    and     rdx, r8
    and     rcx, r8
    or      rdx, rcx
    jz      .Lnone
    tzcnt   rax, rdx
    shr     eax, 3
    ret
.Lnone:
    mov     eax, 8
    ret
.size swar_e8e9, .-swar_e8e9
.section .note.GNU-stack,"",@progbits
