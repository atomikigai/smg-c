/* SPDX-License-Identifier: GPL-3.0-only */
/* Embeds cross-compiled 32-bit Windows helpers (or 0-byte placeholders if no MinGW) */
.section .rodata

.globl smg_unarc_exe_start
.globl smg_unarc_exe_end
.p2align 4
smg_unarc_exe_start:
    .incbin "smg-unarc.exe"
smg_unarc_exe_end:

.globl smg_xinput_test_exe_start
.globl smg_xinput_test_exe_end
.p2align 4
smg_xinput_test_exe_start:
    .incbin "xinput-test.exe"
smg_xinput_test_exe_end:

.globl smg_xtool_bridge_exe_start
.globl smg_xtool_bridge_exe_end
.p2align 4
smg_xtool_bridge_exe_start:
    .incbin "smg-xtool-bridge.exe"
smg_xtool_bridge_exe_end:

.section .note.GNU-stack,"",@progbits
