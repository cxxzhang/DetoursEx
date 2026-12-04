.text
.syntax unified
.arch armv7-a
.thumb
.fpu neon
.balign 4
.globl detour_notify_asm_begin
.hidden detour_notify_asm_begin
.globl detour_notify_asm_end
.hidden detour_notify_asm_end
detour_notify_asm_begin:
.Lstart:
	push        {r0}
	push        {r0-r12,lr}
	vpush       {d0-d15}
	vpush       {d16-d31}
	sub         sp,sp,#0x10
	vmrs        r0,fpscr
	push        {r0}
	mrs         r0,cpsr
	push        {r0}
	sub         sp,sp,#0x10
	mov         r4,sp
	bic         r0,r4,#7
	mov         sp,r0
	add         r0,r4,#0x164
	str         r0,[sp]
	bl          .Lget_notify_caller_ms_asm_pc
.Lreturn_pc:
	str         r0,[sp,#4]
	ldr r0, .Lcallback
	blx         r0
	mov         sp,r4
	cmp         r0,#0
	beq         .Lget_notify_caller_ms_asm_exit
	str         r0,[sp,#0x160]
	add         sp,sp,#0x10
	pop         {r0}
	msr         APSR_nzcvqg,r0
	pop         {r0}
	vmsr        fpscr,r0
	add         sp,sp,#0x10
	vpop        {d16-d31}
	vpop        {d0-d15}
	pop         {r0-r12,lr}
	pop         {pc}
.Lget_notify_caller_ms_asm_pc:
	mov         r0,lr
	sub.w r0, r0, #(.Lreturn_pc - .Lstart + 1)
	mov         pc,lr
.Lget_notify_caller_ms_asm_exit:
	add         sp,sp,#0x10
	pop         {r0}
	msr         APSR_nzcvqg,r0
	pop         {r0}
	vmsr        fpscr,r0
	add         sp,sp,#0x10
	vpop        {d16-d31}
	vpop        {d0-d15}
	pop         {r0-r12,lr}
	add         sp,sp,#4
	bx          lr
	nop
	nop
	nop
	nop
.Lcallback:
	.word 0xaabbccdd
detour_notify_asm_end:
.section .note.GNU-stack,"",%progbits
