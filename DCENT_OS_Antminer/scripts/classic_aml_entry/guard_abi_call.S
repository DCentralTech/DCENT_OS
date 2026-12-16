/* SPDX-License-Identifier: GPL-3.0-only
 * User-mode oracle caller for the resident U-Boot platform ABI.
 * Own anonymous RAM and architectural registers only; no MMIO or firmware entry.
 */
.bss
.balign 8
dcent_abi_expected_sp:
 .quad 0

.text
.balign 4
.global dcent_abi_call
.type dcent_abi_call, %function
.macro CHECK_GPR reg, value, shift
 cmp \reg, #\value
 cset x12, ne
 lsl x12, x12, #\shift
 orr x11, x11, x12
.endm
.macro CHECK_FPR reg, value, shift
 fmov x12, \reg
 cmp x12, #\value
 cset x12, ne
 lsl x12, x12, #\shift
 orr x11, x11, x12
.endm

/* x0=guard entry, x1=argc, x2=argv, x3=owned result record. */
dcent_abi_call:
 sub sp, sp, #320
 str x3, [sp, #0]
 str x0, [sp, #8]
 str x1, [sp, #16]
 str x2, [sp, #24]
 stp x18, x19, [sp, #48]
 stp x20, x21, [sp, #64]
 stp x22, x23, [sp, #80]
 stp x24, x25, [sp, #96]
 stp x26, x27, [sp, #112]
 stp x28, x29, [sp, #128]
 str x30, [sp, #144]
 stp q8, q9, [sp, #160]
 stp q10, q11, [sp, #192]
 stp q12, q13, [sp, #224]
 stp q14, q15, [sp, #256]
 mrs x9, fpcr
 str x9, [sp, #288]
 mrs x9, fpsr
 str x9, [sp, #296]
 adrp x9, dcent_abi_expected_sp
 add x9, x9, :lo12:dcent_abi_expected_sp
 mov x10, sp
 str x10, [x9]
 str x10, [sp, #32]
 mov x9, #0x400000
 msr fpcr, x9
 mov x9, #0x8000000
 msr fpsr, x9
 mov x9, #0x208
 fmov d8, x9
 mov x9, #0x209
 fmov d9, x9
 mov x9, #0x20a
 fmov d10, x9
 mov x9, #0x20b
 fmov d11, x9
 mov x9, #0x20c
 fmov d12, x9
 mov x9, #0x20d
 fmov d13, x9
 mov x9, #0x20e
 fmov d14, x9
 mov x9, #0x20f
 fmov d15, x9
 movz x18, #0x8abc
 movk x18, #0x1234, lsl #16
 movk x18, #0x5678, lsl #32
 movk x18, #0x9abc, lsl #48
 mov x19, #0x119
 mov x20, #0x120
 mov x21, #0x121
 mov x22, #0x122
 mov x23, #0x123
 mov x24, #0x124
 mov x25, #0x125
 mov x26, #0x126
 mov x27, #0x127
 mov x28, #0x128
 mov x29, #0x129
 ldr x9, [sp, #8]
 ldr x0, [sp, #16]
 ldr x1, [sp, #24]
 blr x9

 /* Recover from a stack mismatch without using any claimed preserved GPR. */
 adrp x9, dcent_abi_expected_sp
 add x9, x9, :lo12:dcent_abi_expected_sp
 ldr x9, [x9]
 mov x10, sp
 cmp x10, x9
 cset x11, ne
 lsl x11, x11, #12
 mov sp, x9
 str x0, [sp, #40]
 ldr x9, [sp, #0]
 str x18, [x9, #16]
 str x10, [x9, #24]
 ldr x12, [sp, #32]
 str x12, [x9, #32]
 tst x12, #15
 cset x12, ne
 lsl x12, x12, #23
 orr x11, x11, x12
 movz x12, #0x8abc
 movk x12, #0x1234, lsl #16
 movk x12, #0x5678, lsl #32
 movk x12, #0x9abc, lsl #48
 cmp x18, x12
 cset x12, ne
 orr x11, x11, x12
 CHECK_GPR x19, 0x119, 1
 CHECK_GPR x20, 0x120, 2
 CHECK_GPR x21, 0x121, 3
 CHECK_GPR x22, 0x122, 4
 CHECK_GPR x23, 0x123, 5
 CHECK_GPR x24, 0x124, 6
 CHECK_GPR x25, 0x125, 7
 CHECK_GPR x26, 0x126, 8
 CHECK_GPR x27, 0x127, 9
 CHECK_GPR x28, 0x128, 10
 CHECK_GPR x29, 0x129, 11
 CHECK_FPR d8, 0x208, 13
 CHECK_FPR d9, 0x209, 14
 CHECK_FPR d10, 0x20a, 15
 CHECK_FPR d11, 0x20b, 16
 CHECK_FPR d12, 0x20c, 17
 CHECK_FPR d13, 0x20d, 18
 CHECK_FPR d14, 0x20e, 19
 CHECK_FPR d15, 0x20f, 20
 mrs x12, fpcr
 str x12, [x9, #40]
 mov x13, #0x400000
 cmp x12, x13
 cset x12, ne
 lsl x12, x12, #21
 orr x11, x11, x12
 mrs x12, fpsr
 str x12, [x9, #48]
 mov x13, #0x8000000
 cmp x12, x13
 cset x12, ne
 lsl x12, x12, #22
 orr x11, x11, x12
 str x11, [x9, #0]
 ldr x0, [sp, #40]
 str x0, [x9, #8]
 mov x0, x11
 ldr x12, [sp, #288]
 msr fpcr, x12
 ldr x12, [sp, #296]
 msr fpsr, x12
 ldp q8, q9, [sp, #160]
 ldp q10, q11, [sp, #192]
 ldp q12, q13, [sp, #224]
 ldp q14, q15, [sp, #256]
 ldp x18, x19, [sp, #48]
 ldp x20, x21, [sp, #64]
 ldp x22, x23, [sp, #80]
 ldp x24, x25, [sp, #96]
 ldp x26, x27, [sp, #112]
 ldp x28, x29, [sp, #128]
 ldr x30, [sp, #144]
 add sp, sp, #320
 ret
.size dcent_abi_call, .-dcent_abi_call
.section .note.GNU-stack,"",%progbits
