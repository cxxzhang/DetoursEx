.text
.set noreorder
.set noat
.equ notify_frame_size, 544
.balign 8
.globl detour_notify_asm_begin
.hidden detour_notify_asm_begin
.globl detour_notify_asm_end
.hidden detour_notify_asm_end
detour_notify_asm_begin:
    b .Lentry
    nop
.Lcallback:
    .dword 0xbbbbbbbbaaaaaaaa
.Lentry:
    daddiu $sp, $sp, -notify_frame_size
    .irp reg,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,28,30,31
    sd $\reg, (8*\reg)($sp)
    .endr
#if !defined(__mips_soft_float)
    .irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    sdc1 $f\reg, (256+8*\reg)($sp)
    .endr
    cfc1 $2, $31
    sw $2, 512($sp)
#endif
#if __mips_isa_rev >= 6
    .rept 4
    nop
    .endr
#else
    mfhi $2
    sd $2, 520($sp)
    mflo $2
    sd $2, 528($sp)
#endif
    move $4, $25
    move $5, $sp
    daddiu $6, $sp, notify_frame_size
    ld $25, 8($25)
    jalr $25
    nop
    move $25, $2
#if !defined(__mips_soft_float)
    lw $2, 512($sp)
    ctc1 $2, $31
#endif
#if __mips_isa_rev >= 6
    .rept 4
    nop
    .endr
#else
    ld $2, 520($sp)
    mthi $2
    ld $2, 528($sp)
    mtlo $2
#endif
#if !defined(__mips_soft_float)
    .irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    ldc1 $f\reg, (256+8*\reg)($sp)
    .endr
#endif
    .irp reg,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,28,30,31
    ld $\reg, (8*\reg)($sp)
    .endr
    beqz $25, .Lblocked
    daddiu $sp, $sp, notify_frame_size
#if __mips_isa_rev >= 6
    jalr $0, $25
#else
    jr $25
#endif
    nop
.Lblocked:
    daddiu $sp, $sp, 0
#if __mips_isa_rev >= 6
    jalr $0, $ra
#else
    jr $ra
#endif
    move $2, $zero
detour_notify_asm_end:
.section .note.GNU-stack,"",@progbits
