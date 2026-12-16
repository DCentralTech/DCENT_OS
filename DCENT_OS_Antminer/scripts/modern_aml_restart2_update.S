/* SPDX-License-Identifier: GPL-3.0-only
 * Linux AArch64 __NR_reboot=142: x0 magic1, x1 magic2, x2 command, x3 reason.
 * No instruction in this real syscall entry is executed by the offline tests.
 */
.text
.balign 4
.global dcent_restart2_syscall
.type dcent_restart2_syscall, %function
dcent_restart2_syscall:
    mov x8, #142
    svc #0
    ret
.size dcent_restart2_syscall, .-dcent_restart2_syscall
.section .note.GNU-stack,"",%progbits
