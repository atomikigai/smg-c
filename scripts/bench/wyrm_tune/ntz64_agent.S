/* SPDX-License-Identifier: GPL-3.0-only */
/* Agentic candidate: BMI1 tzcnt. */
.intel_syntax noprefix
.text
.globl ntz64
.type ntz64, @function
.p2align 4
ntz64:
    tzcnt   rax, rdi
    ret
.size ntz64, .-ntz64
.section .note.GNU-stack,"",@progbits
