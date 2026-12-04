#include "notify_arm64_layout.h"

#define DETOURS_NOTIFY_ARM64_FRAME_BYTES (0x10 + DETOURS_NOTIFY_ARM64_RED_ZONE)

.text
.balign 4
.globl detour_notify_asm_begin
.hidden detour_notify_asm_begin
.globl detour_notify_asm_end
.hidden detour_notify_asm_end
detour_notify_asm_begin:
.Lstart:
#ifndef DETOURS_NOTIFY_ARM64_LEGACY
	ldr         x17,[sp],#DETOURS_NOTIFY_ARM64_FRAME_BYTES
#endif
	sub         sp,sp,#DETOURS_NOTIFY_ARM64_FRAME_BYTES
	str         x0,[sp]
	mov         x0,sp
	add         x0,x0,#DETOURS_NOTIFY_ARM64_FRAME_BYTES
	str         x0,[sp,#8]
	sub         sp,sp,#DETOURS_NOTIFY_ARM64_SAVE_BYTES
	stp         x1,x2,[sp,#0x10]
	stp         x3,x4,[sp,#0x20]
	stp         x5,x6,[sp,#0x30]
	stp         x7,x8,[sp,#0x40]
	stp         x9,x10,[sp,#0x50]
	stp         x11,x12,[sp,#0x60]
	stp         x13,x14,[sp,#0x70]
	stp         x15,x16,[sp,#0x80]
	stp         x17,x18,[sp,#0x90]
	stp         x19,x20,[sp,#0xA0]
	stp         x21,x22,[sp,#0xB0]
	stp         x23,x24,[sp,#0xC0]
	stp         x25,x26,[sp,#0xD0]
	stp         x27,x28,[sp,#0xE0]
	stp         x29,x30,[sp,#0xF0]
	stp         q0,q1,[sp,#0x100]
	stp         q2,q3,[sp,#0x120]
	stp         q4,q5,[sp,#0x140]
	stp         q6,q7,[sp,#0x160]
	mrs         x9,nzcv
	str         x9,[sp,#0x180]
	mrs         x9,fpcr
	str         x9,[sp,#0x188]
	mrs         x9,fpsr
	str         x9,[sp,#0x190]
	stp         q8,q9,[sp,#0x1a0]
	stp         q10,q11,[sp,#0x1c0]
	stp         q12,q13,[sp,#0x1e0]
	stp         q14,q15,[sp,#0x200]
	stp         q16,q17,[sp,#0x220]
	stp         q18,q19,[sp,#0x240]
	stp         q20,q21,[sp,#0x260]
	stp         q22,q23,[sp,#0x280]
	stp         q24,q25,[sp,#0x2a0]
	stp         q26,q27,[sp,#0x2c0]
	stp         q28,q29,[sp,#0x2e0]
	stp         q30,q31,[sp,#0x300]
	str         x0,[sp]
	bl          .Lget_notify_caller_ms_asm_pc
.Lreturn_pc:
	str         x0,[sp,#8]
	sub         sp,sp,#0x20
	ldr         x0,[sp,#0x20]
	str         x0,[sp]
	ldr         x0,[sp,#0x28]
	str         x0,[sp,#8]
	ldr x8, .Lcallback
#ifdef __APPLE__
	blraaz      x8
#else
	blr         x8
#endif
	add         sp,sp,#0x20
	ldr         x9,[sp,#0x180]
	msr         nzcv,x9
	ldr         x9,[sp,#0x188]
	msr         fpcr,x9
	ldr         x9,[sp,#0x190]
	msr         fpsr,x9
	ldp         q8,q9,[sp,#0x1a0]
	ldp         q10,q11,[sp,#0x1c0]
	ldp         q12,q13,[sp,#0x1e0]
	ldp         q14,q15,[sp,#0x200]
	ldp         q16,q17,[sp,#0x220]
	ldp         q18,q19,[sp,#0x240]
	ldp         q20,q21,[sp,#0x260]
	ldp         q22,q23,[sp,#0x280]
	ldp         q24,q25,[sp,#0x2a0]
	ldp         q26,q27,[sp,#0x2c0]
	ldp         q28,q29,[sp,#0x2e0]
	ldp         q30,q31,[sp,#0x300]
	ldp         q0,q1,[sp,#0x100]
	ldp         q2,q3,[sp,#0x120]
	ldp         q4,q5,[sp,#0x140]
	ldp         q6,q7,[sp,#0x160]
	ldp         x1,x2,[sp,#0x10]
	ldp         x3,x4,[sp,#0x20]
	ldp         x5,x6,[sp,#0x30]
	ldp         x7,x8,[sp,#0x40]
	ldp         x9,x10,[sp,#0x50]
	ldp         x11,x12,[sp,#0x60]
	ldp         x13,x14,[sp,#0x70]
	ldp         x15,x16,[sp,#0x80]
	ldp         x17,x18,[sp,#0x90]
	ldp         x19,x20,[sp,#0xA0]
	ldp         x21,x22,[sp,#0xB0]
	ldp         x23,x24,[sp,#0xC0]
	ldp         x25,x26,[sp,#0xD0]
	ldp         x27,x28,[sp,#0xE0]
	ldp         x29,x30,[sp,#0xF0]
	add         sp,sp,#DETOURS_NOTIFY_ARM64_SAVE_BYTES
	nop
	cbz         x0,.Lget_notify_caller_ms_asm_exit
#ifdef DETOURS_NOTIFY_ARM64_LEGACY
	mov         x16,x0
	ldr         x0,[sp]
	add         sp,sp,#DETOURS_NOTIFY_ARM64_FRAME_BYTES
#else
	str         x16,[sp,#-0x10]!
	mov         x16,x0
	ldr         x0,[sp,#0x10]
#endif
#ifdef __APPLE__
	braaz       x16
#else
	br          x16
#endif
.Lget_notify_caller_ms_asm_pc:
	mov         x0,x30
	sub x0, x0, #(.Lreturn_pc - .Lstart)
	ret
.Lget_notify_caller_ms_asm_exit:
	ldr         x0,[sp]
	add         sp,sp,#DETOURS_NOTIFY_ARM64_FRAME_BYTES
	ret
	ret
	nop
.Lcallback:
	.quad 0xbbbbbbbbaaaaaaaa
detour_notify_asm_end:
.section .note.GNU-stack,"",%progbits
